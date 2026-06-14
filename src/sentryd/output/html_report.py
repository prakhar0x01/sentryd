"""HTML report output plugin.

Renders a self-contained, shareable report via a Jinja template. Autoescape is on:
finding text (which can include attacker-controlled package strings) is escaped,
never injected as raw HTML. Shows a severity summary, per-finding cards, and the
LLM behavioral verdict (with quoted behaviors) when the deep tier ran.
"""

from __future__ import annotations

from collections import Counter

from jinja2 import Environment, select_autoescape

from sentryd.core.models import ScanResult, Severity
from sentryd.core.plugins import OutputPlugin, register_output

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Sentryd scan report</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 60rem;
           color: #1a1a1a; line-height: 1.45; }
    h1 { margin-bottom: 0.25rem; }
    .meta { color: #555; font-size: 0.9rem; margin-bottom: 1rem; }
    .summary span { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 0.4rem;
                    margin-right: 0.4rem; font-size: 0.85rem; font-weight: 600; color: #fff; }
    .sev-critical { background: #7c1f1f; } .sev-high { background: #c0392b; }
    .sev-medium { background: #d68910; } .sev-low { background: #2980b9; }
    .sev-info { background: #7f8c8d; }
    .card { border: 1px solid #e0e0e0; border-left: 5px solid #ccc; border-radius: 0.4rem;
            padding: 0.8rem 1rem; margin: 0.8rem 0; }
    .card.critical { border-left-color: #7c1f1f; } .card.high { border-left-color: #c0392b; }
    .card.medium { border-left-color: #d68910; } .card.low { border-left-color: #2980b9; }
    .card.info { border-left-color: #7f8c8d; }
    .card h3 { margin: 0 0 0.3rem; font-size: 1rem; }
    .badge { font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
    .pkg { font-family: ui-monospace, monospace; color: #444; }
    .verdict { background: #faf3e0; border-radius: 0.3rem;
               padding: 0.5rem 0.7rem; margin-top: 0.5rem; }
    .empty { color: #2a7; font-weight: 600; }
    code { background: #f4f4f4; padding: 0.05rem 0.3rem; border-radius: 0.2rem; }
    ul { margin: 0.3rem 0; }
  </style>
</head>
<body>
  <h1>🛡️ Sentryd scan report</h1>
  <p class="meta">
    {{ result.scanned_path }} · {{ result.packages_scanned }} package(s) ·
    LLM tier {{ "on" if result.llm_tier_used else "off" }} · {{ result.timestamp }}
  </p>

  <p class="summary">
    {% for sev, n in counts %}<span class="sev-{{ sev }}">{{ n }} {{ sev }}</span>{% endfor %}
    {% if not result.findings %}<span class="empty">0 findings detected.</span>{% endif %}
  </p>

  {% for f in findings %}
  <div class="card {{ f.severity.value }}">
    <h3><span class="badge">{{ f.severity.value }}</span> &middot; {{ f.name }}</h3>
    <p class="pkg">{{ f.package.name }}@{{ f.package.version }} &middot; rule
       <code>{{ f.rule_id }}</code> &middot; confidence {{ f.confidence.value }}</p>
    <p>{{ f.explanation }}</p>
    <p><strong>Remediation:</strong> {{ f.remediation }}</p>
    {% if f.mitre_techniques %}
    <p><strong>ATT&amp;CK:</strong> {{ f.mitre_techniques | join(", ") }}</p>
    {% endif %}
    {% if f.llm_verdict %}
    <div class="verdict">
      <strong>LLM verdict:</strong> {{ f.llm_verdict.verdict.value }}
      (confidence {{ "%.2f"|format(f.llm_verdict.confidence) }})
      {% if f.llm_verdict.self_propagation %}&middot; <strong>self-propagating</strong>{% endif %}
      {% if f.llm_verdict.behaviors %}
      <ul>
        {% for b in f.llm_verdict.behaviors %}
        <li><strong>{{ b.behavior }}</strong> — {{ b.evidence }} <em>({{ b.location }})</em></li>
        {% endfor %}
      </ul>
      {% endif %}
    </div>
    {% endif %}
  </div>
  {% endfor %}
</body>
</html>
"""


@register_output("html")
class HtmlOutput(OutputPlugin):
    """Renders a :class:`ScanResult` as a standalone HTML document."""

    def render(self, result: ScanResult) -> str:
        tally = Counter(f.severity for f in result.findings)
        counts = [(sev.value, tally[sev]) for sev in _SEVERITY_ORDER if tally[sev]]
        ordered = sorted(
            result.findings,
            key=lambda f: _SEVERITY_ORDER.index(f.severity),
        )
        env = Environment(autoescape=select_autoescape(["html", "xml"]))
        template = env.from_string(_TEMPLATE)
        return template.render(result=result, findings=ordered, counts=counts)
