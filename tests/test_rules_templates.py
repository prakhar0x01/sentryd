"""Every rule template renders to parseable output (STEP 7 contract)."""

from __future__ import annotations

import yaml

from sentryd.rules import falco, kql, sigma, yara_gen


def test_sigma_template_parses_as_yaml() -> None:
    doc = yaml.safe_load(sigma.render(None))
    assert doc["detection"]["condition"] == "selection"
    assert doc["level"] == "high"
    assert doc["tags"]


def test_kql_template_targets_real_table() -> None:
    query = kql.render(None)
    assert "DeviceProcessEvents" in query
    assert "ProcessCommandLine" in query


def test_falco_template_parses_as_yaml() -> None:
    doc = yaml.safe_load(falco.render(None))
    assert isinstance(doc, list)
    assert "rule" in doc[0]
    assert doc[0]["priority"] == "WARNING"


def test_yara_template_has_rule_and_condition() -> None:
    rule = yara_gen.render(None)
    assert rule.startswith("rule ")
    assert "condition:" in rule
    assert "meta:" in rule
