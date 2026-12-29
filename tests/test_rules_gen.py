"""Tests for topology- and scenario-aware detection rule generation (Wazuh XML + Sigma YAML)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.parsers import parse_architecture_path
from archsim.rules_gen import generate_detection_rules
from archsim.simulator.dsl import load_custom_scenarios_yaml

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_rules_gen_builtin_enterprise_and_k8s_xml_sigma_valid() -> None:
    for fname in ("enterprise_saas.yaml", "k8s_workloads.yaml"):
        spec = parse_architecture_path(EXAMPLES / fname, use_llm=False)
        comp_ids = {c.id for c in spec.components}
        res = generate_detection_rules(spec, base_rule_id=100600)
        assert res.rule_count >= 1
        assert len(res.scenarios_covered) >= 1

        # Validate Wazuh XML well-formedness & wire-format decoder alignment
        root = ET.fromstring(res.wazuh_xml)
        assert root.tag == "group"
        rule_elems = root.findall("rule")
        assert len(rule_elems) == res.rule_count + 1
        assert rule_elems[0].attrib["id"] == "100600"
        parent_loc = rule_elems[0].find("location")
        assert parent_loc is not None and "/var/log/archsim" in (parent_loc.text or "")
        assert "/var/log/collector/" in (parent_loc.text or "")
        by_id = {e.attrib["id"]: e for e in rule_elems[1:]}
        for r in res.rules:
            elem = by_id[r.rule_id]
            desc = elem.find("description")
            assert desc is not None and desc.text
            loc = elem.find("location")
            if_sid = elem.find("if_sid")
            if r.log_source in ("waf", "http_access"):
                assert loc is not None and "/var/log/nginx/access.log" in (loc.text or "")
                assert "nginx-access.log" in (loc.text or "")
                assert if_sid is None
            elif r.log_source == "firewall":
                assert loc is not None and loc.text == "paloalto.log"
                assert if_sid is None
            elif r.log_source == "ssh_auth":
                assert loc is not None and loc.text == "auth.log"
                assert if_sid is None
            else:
                assert if_sid is not None and if_sid.text == "100600"
                ls_field = elem.find("field[@name='log_source']")
                assert ls_field is not None and ls_field.text

        # Validate Sigma multi-document YAML structure
        docs = [d for d in yaml.safe_load_all(res.sigma_yaml) if d is not None]
        assert len(docs) == res.rule_count
        for d in docs:
            for key in ("title", "id", "logsource", "detection", "level", "tags"):
                assert key in d
            assert d["level"] in ("critical", "high", "medium", "low")

        # Every resolved target_component must actually belong to the topology
        for r in res.rules:
            assert set(r.target_components) <= comp_ids


def test_rules_gen_custom_scenario_steps() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    custom_yaml = """
id: custom_secret_theft
name: Custom Secret Exfiltration
actor_category: compromised_service
steps:
  - log_source: k8s_audit
    mitre_tactic: Credential Access
    mitre_technique: T1552.007
    event_type: secret_enum_burst
    action: list_secrets
    outcome: alert
    severity: critical
    details:
      uri: /api/v1/namespaces/prod/secrets
"""
    custom_map = load_custom_scenarios_yaml(custom_yaml)
    res = generate_detection_rules(
        spec,
        scenario_ids=["custom_secret_theft"],
        custom_scenarios=custom_map,
        base_rule_id=100700,
    )
    assert res.rule_count == 1
    r = res.rules[0]
    assert r.scenario_id == "custom_secret_theft"
    assert r.wazuh_level == 12
    assert "T1552.007" in r.mitre_techniques
    assert "/api/v1/namespaces/prod/secrets" in r.match_patterns
    assert "secret_enum_burst" in res.wazuh_xml
    assert "secret_enum_burst" in res.sigma_yaml


def test_rules_api_endpoint_and_validation() -> None:
    client = TestClient(app)

    bad = client.post("/api/v1/rules/generate", json={})
    assert bad.status_code == 422

    content = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")
    r_both = client.post(
        "/api/v1/rules/generate",
        json={"content": content, "format": "topology", "rule_format": "both"},
    )
    assert r_both.status_code == 200
    body = r_both.json()
    assert body["rule_count"] >= 1
    assert "wazuh_xml" in body and "sigma_yaml" in body

    r_wazuh = client.post(
        "/api/v1/rules/generate",
        json={"content": content, "format": "topology", "rule_format": "wazuh"},
    )
    assert r_wazuh.status_code == 200
    assert "wazuh_xml" in r_wazuh.json() and "sigma_yaml" not in r_wazuh.json()


def test_rules_cli_formats_and_out_dir(tmp_path: Path) -> None:
    runner = CliRunner()
    arch_path = str(EXAMPLES / "enterprise_saas.yaml")

    r_w = runner.invoke(cli_app, ["rules", arch_path, "--format", "wazuh", "--no-llm"])
    assert r_w.exit_code == 0, r_w.output
    ET.fromstring(r_w.stdout)

    r_s = runner.invoke(cli_app, ["rules", arch_path, "--format", "sigma", "--no-llm"])
    assert r_s.exit_code == 0, r_s.output
    assert len([d for d in yaml.safe_load_all(r_s.stdout) if d]) >= 1

    out_dir = tmp_path / "rules_out"
    r_dir = runner.invoke(
        cli_app,
        ["rules", arch_path, "--format", "both", "--out", str(out_dir), "--no-llm"],
    )
    assert r_dir.exit_code == 0, r_dir.output
    assert (out_dir / "archsim_generated_rules.xml").is_file()
    assert (out_dir / "archsim_sigma_rules.yml").is_file()


def test_rules_gen_parent_rule_id_coexistence_mode() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    res = generate_detection_rules(spec, base_rule_id=100600, parent_rule_id=100500)
    root = ET.fromstring(res.wazuh_xml)
    rule_elems = root.findall("rule")
    # No duplicate level=0 parent rule emitted when parent_rule_id is specified
    assert len(rule_elems) == res.rule_count
    assert all(e.attrib["id"] != "100600" for e in rule_elems)
    json_children = [e for e in rule_elems if e.find("if_sid") is not None]
    assert json_children
    for child in json_children:
        if_sid = child.find("if_sid")
        assert if_sid is not None and if_sid.text == "100500"
        sev_field = child.find("field[@name='severity']")
        assert sev_field is not None and sev_field.attrib.get("type") == "pcre2"


def test_base_archsim_rules_xml_matches_collector_path() -> None:
    rules_path = Path(__file__).resolve().parent.parent / "labs" / "wazuh" / "archsim_rules.xml"
    root = ET.fromstring(rules_path.read_text(encoding="utf-8"))
    base_rule = root.find("rule[@id='100500']")
    assert base_rule is not None
    loc = base_rule.find("location")
    assert loc is not None
    assert "/var/log/archsim" in (loc.text or "")
    assert "/var/log/collector/" in (loc.text or "")
