"""LLM triage: decide what reaches the model.

The golden rule (LLM-tier design): the model never sees a whole
tarball. Only static findings explicitly marked ``escalate_to_llm`` proceed to
behavioral analysis, and only their evidence regions are sent — never whole
files or directories.

The file slicing that builds the model's input lives in ``analysis/llm/select.py``.
"""

from __future__ import annotations

from sentryd.core.logging import get_logger
from sentryd.core.models import StaticFinding

log = get_logger(__name__)


def select_for_llm(findings: list[StaticFinding]) -> list[StaticFinding]:
    """Return only the findings that warrant LLM behavioral review.

    A finding reaches the model only if the static tier marked it for a reason
    (``escalate_to_llm``). If nothing qualifies, the package never reaches the
    LLM tier at all — which is the common, ~$0 case.
    """

    selected = [f for f in findings if f.escalate_to_llm]
    log.debug("llm.triage", candidates=len(findings), selected=len(selected))
    return selected
