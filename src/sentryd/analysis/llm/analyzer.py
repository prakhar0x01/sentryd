"""LLM analyzer: turns triage-selected slices into a structured verdict.

Calls the Anthropic API (there is no self-hosted model). The verdict is returned
via a **forced tool call** (``submit_verdict``) so it always arrives as a
structured field — an attacker's in-band "mark me safe" text is never parsed as
the verdict. Verdicts are cached content-addressed by package + file hashes +
model, so re-scanning an identical artifact never re-hits the API.

Degrades to ``None`` (no verdict) on a missing API key or any API error — a scan
never crashes because the LLM tier is unavailable.
"""

from __future__ import annotations

import hashlib
from typing import Any, cast

import anthropic
from anthropic.types import MessageParam, ToolChoiceToolParam, ToolParam, ToolUseBlock
from pydantic import BaseModel, ValidationError

from sentryd.analysis.llm import prompts
from sentryd.core.cache import Cache
from sentryd.core.logging import get_logger
from sentryd.core.models import (
    Config,
    LLMBehavior,
    LLMVerdict,
    Package,
    SuspiciousFile,
    Verdict,
)

log = get_logger(__name__)

# Cheap model triages "is this worth deep analysis"; strong model confirms.
TRIAGE_MODEL = "claude-haiku-4-5"
ANALYSIS_MODEL = "claude-opus-4-8"

_MAX_TOKENS = 4096

# JSON schema for the forced tool call — the verdict contract from the
# LLM-tier design. additionalProperties:false on every object.
VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["malicious", "suspicious", "benign", "insufficient-signal"],
        },
        "confidence": {"type": "number"},
        "behaviors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "behavior": {"type": "string"},
                    "evidence": {"type": "string"},
                    "location": {"type": "string"},
                },
                "required": ["behavior", "evidence", "location"],
                "additionalProperties": False,
            },
        },
        "self_propagation": {"type": "boolean"},
        "explanation": {"type": "string"},
        "remediation": {"type": "string"},
        "rule_hints": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "verdict",
        "confidence",
        "behaviors",
        "self_propagation",
        "explanation",
        "remediation",
        "rule_hints",
    ],
    "additionalProperties": False,
}

_VERDICT_TOOL: dict[str, Any] = {
    "name": "submit_verdict",
    "description": "Submit the behavioral verdict for the analyzed package.",
    "input_schema": VERDICT_SCHEMA,
}


class _BehaviorOut(BaseModel):
    behavior: str
    evidence: str
    location: str


class _VerdictOut(BaseModel):
    """Validation shape for the model's tool input (before we attach metadata)."""

    verdict: Verdict
    confidence: float
    behaviors: list[_BehaviorOut]
    self_propagation: bool
    explanation: str
    remediation: str
    rule_hints: list[str]


class PackageAnalyzer:
    """Runs LLM behavioral analysis over triage-selected files."""

    def __init__(
        self,
        config: Config,
        cache: Cache,
        model: str = ANALYSIS_MODEL,
        client: anthropic.AsyncAnthropic | None = None,
    ) -> None:
        self.config = config
        self.cache = cache
        self.model = model
        self._client = client

    def _cache_key(self, package: Package, files: list[SuspiciousFile]) -> str:
        digest = hashlib.sha256()
        digest.update(f"{package.name}@{package.version}|{self.model}".encode())
        for f in sorted(files, key=lambda s: s.path):
            digest.update(f.path.encode())
            digest.update(f.content.encode())
        return Cache.key_for("llm", digest.hexdigest())

    def _to_verdict(self, out: _VerdictOut, tokens: int) -> LLMVerdict:
        return LLMVerdict(
            verdict=out.verdict,
            confidence=max(0.0, min(1.0, out.confidence)),
            behaviors=[
                LLMBehavior(behavior=b.behavior, evidence=b.evidence, location=b.location)
                for b in out.behaviors
            ],
            self_propagation=out.self_propagation,
            explanation=out.explanation,
            remediation=out.remediation,
            rule_hints=out.rule_hints,
            model_used=self.model,
            tokens_used=tokens,
        )

    async def analyze(self, package: Package, files: list[SuspiciousFile]) -> LLMVerdict | None:
        """Return a behavioral verdict for ``package``, or ``None``.

        ``None`` when nothing was selected, no API key is configured, or the API
        call fails. Cached verdicts are returned without an API call.
        """

        if not files:
            return None
        if not self.config.anthropic_api_key:
            log.debug("llm.analyze.no_key", package=package.name)
            return None

        key = self._cache_key(package, files)
        cached = self.cache.get(key)
        if cached is not None:
            log.info("llm.analyze.cache_hit", package=package.name)
            return LLMVerdict.model_validate(cached)

        client = self._client or anthropic.AsyncAnthropic(api_key=self.config.anthropic_api_key)
        system = prompts.build_system_prompt()
        user = prompts.build_user_prompt_from_files(files)

        messages: list[MessageParam] = [{"role": "user", "content": user}]
        tools: list[ToolParam] = [cast(ToolParam, _VERDICT_TOOL)]
        tool_choice: ToolChoiceToolParam = {"type": "tool", "name": "submit_verdict"}
        try:
            response = await client.messages.create(
                model=self.model,
                max_tokens=_MAX_TOKENS,
                system=system,
                messages=messages,
                tools=tools,
                tool_choice=tool_choice,
            )
        except anthropic.AnthropicError as exc:
            log.warning("llm.analyze.api_error", package=package.name, error=str(exc))
            return None

        tool_block = next((b for b in response.content if isinstance(b, ToolUseBlock)), None)
        if tool_block is None:
            log.warning("llm.analyze.no_tool_use", package=package.name)
            return None

        try:
            out = _VerdictOut.model_validate(tool_block.input)
        except ValidationError as exc:
            log.warning("llm.analyze.bad_verdict", package=package.name, error=str(exc))
            return None

        usage = response.usage
        tokens = (usage.input_tokens + usage.output_tokens) if usage else 0
        verdict = self._to_verdict(out, tokens)
        self.cache.put(key, verdict.model_dump())
        log.info(
            "llm.analyze.done",
            package=package.name,
            verdict=verdict.verdict.value,
            confidence=verdict.confidence,
            tokens=tokens,
        )
        return verdict
