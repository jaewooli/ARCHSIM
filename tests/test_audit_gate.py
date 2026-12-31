from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)
from archsim.security.audit import (
    format_audit_markdown,
    format_audit_sarif,
    run_architecture_audit,
)


def _hardened_spec() -> ArchitectureSpec:
    return ArchitectureSpec(
        name="HardenedSaaS",
        components=[
            InfraComponent(
                id="edge-waf",
                name="Edge WAF",
                type=AssetType.WAF,
                zone=NetworkZone.DMZ,
                exposure="public",
                log_sources=[LogSourceType.WAF],
            ),
            InfraComponent(
                id="app-alb",
                name="Public ALB",
                type=AssetType.LOAD_BALANCER,
                zone=NetworkZone.DMZ,
                exposure="public",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="web-api",
                name="Web API",
                type=AssetType.WEB_APP,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                metadata={"http_tokens": "required", "tls_enabled": True},
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="prod-db",
                name="Prod PostgreSQL",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="restricted",
                criticality="tier0_crown_jewel",
                metadata={"encrypted": True},
                log_sources=[LogSourceType.DB_AUDIT],
            ),
            InfraComponent(
                id="okta-sso",
                name="Okta SSO",
                type=AssetType.IDP_SSO,
                zone=NetworkZone.CLOUD_CONTROL_PLANE,
                exposure="internal",
                metadata={"mfa_enforced": True},
                log_sources=[LogSourceType.IDP_AUTH],
            ),
            InfraComponent(
                id="corp-edr",
                name="CrowdStrike EDR",
                type=AssetType.EDR,
                zone=NetworkZone.CORPORATE,
                exposure="internal",
                log_sources=[LogSourceType.EDR_PROCESS],
            ),
        ],
        edges=[
            InfraEdge(source="edge-waf", target="app-alb", protocol="https", allowed_ports=[443]),
            InfraEdge(source="app-alb", target="web-api", protocol="https", allowed_ports=[8443]),
            InfraEdge(source="web-api", target="prod-db", protocol="postgres", allowed_ports=[5432]),
            InfraEdge(source="okta-sso", target="web-api", protocol="https", allowed_ports=[443]),
            InfraEdge(source="corp-edr", target="okta-sso", protocol="https", allowed_ports=[443]),
        ],
    )


def _vulnerable_spec() -> ArchitectureSpec:
    return ArchitectureSpec(
        name="VulnLab",
        components=[
            InfraComponent(
                id="public-gateway",
                name="Public LB",
                type=AssetType.LOAD_BALANCER,
                zone=NetworkZone.DMZ,
                exposure="public",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="public-rds",
                name="Exposed RDS",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="public",
                criticality="tier0_crown_jewel",
                vulnerabilities=["CVE-2024-10979"],
                metadata={"encrypted": False},
                log_sources=[LogSourceType.DB_AUDIT],
            ),
            InfraComponent(
                id="legacy-vm",
                name="Legacy EC2",
                type=AssetType.VM_SERVER,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                metadata={"imds_v1": True},
                log_sources=[LogSourceType.SSH_AUTH],
            ),
            InfraComponent(
                id="weak-idp",
                name="No-MFA IdP",
                type=AssetType.IDP_SSO,
                zone=NetworkZone.CLOUD_CONTROL_PLANE,
                exposure="internal",
                metadata={"mfa_enforced": False},
                log_sources=[LogSourceType.IDP_AUTH],
            ),
            InfraComponent(
                id="open-s3",
                name="Public Bucket",
                type=AssetType.OBJECT_STORAGE,
                zone=NetworkZone.DATA,
                exposure="restricted",
                metadata={"acl": "public-read"},
                log_sources=[LogSourceType.STORAGE_ACCESS],
            ),
            InfraComponent(
                id="priv-k8s",
                name="Privileged Pod Cluster",
                type=AssetType.KUBERNETES,
                zone=NetworkZone.PRIVATE_APP,
                exposure="public",
                metadata={"privileged": True},
                log_sources=[LogSourceType.K8S_AUDIT],
            ),
        ],
        edges=[
            InfraEdge(source="public-gateway", target="public-rds", protocol="postgres", allowed_ports=[5432]),
            InfraEdge(source="public-gateway", target="open-s3", protocol="https"),
        ],
    )


def test_audit_hardened_topology_passes() -> None:
    report = run_architecture_audit(_hardened_spec(), fail_on="high", use_llm=False)
    assert report.passed is True
    assert report.summary["critical"] == 0
    assert report.summary["high"] == 0
    assert report.risk_score < 20
    assert any(p.is_crown_jewel for p in report.attack_paths)


def test_audit_vulnerable_topology_detects_all_classes() -> None:
    report = run_architecture_audit(_vulnerable_spec(), fail_on="high", use_llm=False)
    assert report.passed is False
    rule_ids = {f.rule_id for f in report.findings}
    assert "ARCHSIM-EXP-001" in rule_ids
    assert "ARCHSIM-EXP-002" in rule_ids
    assert "ARCHSIM-CVE-001" in rule_ids
    assert "ARCHSIM-MISC-001" in rule_ids
    assert "ARCHSIM-MISC-002" in rule_ids
    assert "ARCHSIM-MISC-003" in rule_ids
    assert "ARCHSIM-MISC-004" in rule_ids
    assert "ARCHSIM-MISC-005" in rule_ids
    assert "ARCHSIM-SG-001" in rule_ids
    assert "ARCHSIM-SG-002" in rule_ids
    assert "ARCHSIM-PATH-001" in rule_ids
    assert report.risk_score == 100

    by_rule = {f.rule_id: f for f in report.findings}
    for rid in ("ARCHSIM-EXP-001", "ARCHSIM-MISC-001", "ARCHSIM-MISC-003", "ARCHSIM-MISC-004", "ARCHSIM-SG-001"):
        assert by_rule[rid].fix_snippet, f"Expected fix_snippet on {rid}"

    pass_none = run_architecture_audit(_vulnerable_spec(), fail_on="none", use_llm=False)
    assert pass_none.passed is True


def test_audit_markdown_and_sarif_formats() -> None:
    report = run_architecture_audit(_vulnerable_spec(), fail_on="high", use_llm=False)

    md = format_audit_markdown(report)
    assert "ArchSim Security Gate: ❌ FAILED" in md
    assert "| Critical | High | Medium | Low | Info | Total |" in md
    assert "public-rds" in md
    assert "public-gateway -> public-rds" in md
    assert "[Crown Jewel]" in md
    assert "<details>" in md
    assert "aws_s3_bucket_public_access_block" in md

    sarif = format_audit_sarif(report, artifact_uri="infra/main.tf")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "archsim"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert run["results"]
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in ("error", "warning", "note")
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "infra/main.tf"
    assert any("fix_snippet" in r["properties"] for r in run["results"])


def test_audit_api_endpoint_formats_and_validation() -> None:
    client = TestClient(app)

    bad = client.post("/api/v1/audit", json={})
    assert bad.status_code == 422

    vuln_yaml = """
name: APIVuln
components:
  - id: db-1
    type: database
    zone: data
    exposure: public
    vulnerabilities:
      - CVE-2024-9999
edges: []
"""
    res_json = client.post("/api/v1/audit", json={"content": vuln_yaml, "format": "topology", "fail_on": "high"})
    assert res_json.status_code == 200
    body = res_json.json()
    assert body["passed"] is False
    assert body["summary"]["critical"] >= 1

    res_md = client.post(
        "/api/v1/audit",
        json={"content": vuln_yaml, "format": "topology", "output_format": "markdown", "fail_on": "high"},
    )
    assert res_md.status_code == 200
    assert "ArchSim Security Gate" in res_md.json()["markdown"]

    res_sarif = client.post(
        "/api/v1/audit",
        json={
            "architecture": _hardened_spec().model_dump(mode="json"),
            "output_format": "sarif",
            "artifact_uri": "arch/hardened.yaml",
        },
    )
    assert res_sarif.status_code == 200
    assert res_sarif.json()["passed"] is True
    assert res_sarif.json()["sarif"]["version"] == "2.1.0"

    res_combo = client.post(
        "/api/v1/audit",
        json={
            "content": vuln_yaml,
            "format": "topology",
            "include_markdown": True,
            "include_sarif": True,
        },
    )
    assert res_combo.status_code == 200
    combo = res_combo.json()
    assert "markdown" in combo and "sarif" in combo and combo["sarif"]["version"] == "2.1.0"


def test_audit_cli_exit_codes_and_output_file(tmp_path: Path) -> None:
    runner = CliRunner()

    vuln_file = tmp_path / "vuln.yaml"
    vuln_file.write_text(
        "name: CLIVuln\ncomponents:\n"
        "  - id: pub-db\n    type: database\n    zone: data\n    exposure: public\n"
        "    vulnerabilities: [CVE-2024-0001]\n",
        encoding="utf-8",
    )
    out_sarif = tmp_path / "reports" / "archsim.sarif"
    res_fail = runner.invoke(
        cli_app,
        ["audit", str(vuln_file), "--format", "sarif", "--fail-on", "high", "--out", str(out_sarif), "--no-llm"],
    )
    assert res_fail.exit_code == 2
    parsed = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"
    assert len(parsed["runs"][0]["results"]) >= 1

    clean_file = tmp_path / "clean.yaml"
    clean_file.write_text(
        "name: CLIClean\ncomponents:\n"
        "  - id: waf\n    type: waf\n    zone: dmz\n    exposure: public\n"
        "  - id: api\n    type: web_app\n    zone: private_app\n    exposure: internal\n"
        "  - id: db\n    type: database\n    zone: data\n    exposure: restricted\n"
        "  - id: okta\n    type: idp_sso\n    zone: cloud_control_plane\n    exposure: internal\n"
        "edges:\n"
        "  - {source: waf, target: api, protocol: https, allowed_ports: [443]}\n"
        "  - {source: api, target: db, protocol: postgres, allowed_ports: [5432]}\n",
        encoding="utf-8",
    )
    res_ok = runner.invoke(
        cli_app,
        ["audit", str(clean_file), "--format", "markdown", "--fail-on", "high", "--no-llm"],
    )
    assert res_ok.exit_code == 0
    assert "PASSED" in res_ok.stdout

    repo_tf = Path("examples/aws_infra.tf")
    if repo_tf.is_file():
        res_tf = runner.invoke(cli_app, ["audit", str(repo_tf), "--format", "json", "--fail-on", "none", "--no-llm"])
        assert res_tf.exit_code == 0
        tf_data = json.loads(res_tf.stdout)
        assert tf_data["component_count"] >= 1


def test_audit_k8s_docker_risks_and_hardened_calibration() -> None:
    spec = ArchitectureSpec(
        name="ContainerRisks",
        components=[
            InfraComponent(
                id="ci-runner",
                name="Build Runner",
                type=AssetType.CICD,
                zone=NetworkZone.MANAGEMENT,
                exposure="internal",
                metadata={"security_risks": ["docker_sock", "host_pid"]},
                log_sources=[LogSourceType.CICD_AUDIT],
            ),
            InfraComponent(
                id="k8s-cp",
                name="K8s API",
                type=AssetType.KUBERNETES,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                tags={"rbac_overprivileged": "true"},
                log_sources=[LogSourceType.K8S_AUDIT],
            ),
        ],
    )
    report = run_architecture_audit(spec, fail_on="high", use_llm=False)
    rids = {f.rule_id for f in report.findings}
    assert "ARCHSIM-MISC-004" in rids
    assert "ARCHSIM-MISC-006" in rids
    assert "ARCHSIM-MISC-007" in rids
    assert report.passed is False

    from archsim.parsers import parse_architecture_path

    ent_path = Path("examples/enterprise_saas.yaml")
    if ent_path.is_file():
        ent = parse_architecture_path(ent_path, use_llm=False)
        ent_rep = run_architecture_audit(ent, fail_on="medium", use_llm=False)
        assert ent_rep.risk_score <= 15
        assert ent_rep.passed is True
        realism_ids = {f.rule_id for f in ent_rep.findings if f.rule_id.startswith("ARCHSIM-REALISM-")}
        assert realism_ids == set()


def test_audit_architectural_realism_checks() -> None:
    """Verify ARCHSIM-REALISM-001..006 catch unrealistic protocols, SaaS zoning, and K8s overlap."""
    spec = ArchitectureSpec(
        name="Unrealistic Demo",
        source_format="yaml",
        components=[
            InfraComponent(id="mail_gw", name="Proofpoint", type=AssetType.EMAIL_GATEWAY, zone=NetworkZone.INTERNET, vendor="proofpoint", exposure="public"),
            InfraComponent(id="corp_pc", name="Employee PC", type=AssetType.WORKSTATION, zone=NetworkZone.CORPORATE, exposure="internal"),
            InfraComponent(id="vpn", name="VPN", type=AssetType.VPN, zone=NetworkZone.DMZ, exposure="public"),
            InfraComponent(id="bastion", name="Bastion", type=AssetType.BASTION, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
            InfraComponent(id="eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="web", name="Web App", type=AssetType.WEB_APP, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="edr", name="CrowdStrike", type=AssetType.EDR, zone=NetworkZone.CORPORATE, vendor="crowdstrike_falcon", exposure="internal"),
        ],
        edges=[
            InfraEdge(source="mail_gw", target="corp_pc", protocol="smtp", allowed_ports=[25]),
            InfraEdge(source="vpn", target="bastion", protocol="tcp/443", allowed_ports=[443]),
            InfraEdge(source="bastion", target="eks", protocol="ssh", allowed_ports=[22]),
        ],
    )
    report = run_architecture_audit(spec, fail_on="high", use_llm=False)
    rids = {f.rule_id for f in report.findings}
    assert "ARCHSIM-REALISM-001" in rids
    assert "ARCHSIM-REALISM-002" in rids
    assert "ARCHSIM-REALISM-003" in rids
    assert "ARCHSIM-REALISM-004" in rids
    assert "ARCHSIM-REALISM-005" in rids
    assert "ARCHSIM-REALISM-006" in rids


def test_audit_separates_cves_from_config_advisories() -> None:
    """Verify CVE-* emits ARCHSIM-CVE-001 (high/critical) while general flags emit ARCHSIM-MISC-ADV (medium)."""
    spec = ArchitectureSpec(
        name="VulnVsAdvisory",
        source_format="yaml",
        components=[
            InfraComponent(
                id="web_a",
                name="Web A",
                type=AssetType.WEB_APP,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                vulnerabilities=["CVE-2021-44228", "logging_sampling_only"],
            ),
            InfraComponent(
                id="db_a",
                name="DB A",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="restricted",
                vulnerabilities=["unencrypted_backups"],
            ),
        ],
    )
    report = run_architecture_audit(spec, fail_on="high", use_llm=False)
    by_rule = {(f.target, f.rule_id): f.severity for f in report.findings}
    assert by_rule[("web_a", "ARCHSIM-CVE-001")] == "high"
    assert by_rule[("web_a", "ARCHSIM-MISC-ADV")] == "medium"
    assert ("db_a", "ARCHSIM-CVE-001") not in by_rule
    assert by_rule[("db_a", "ARCHSIM-MISC-ADV")] == "medium"


def test_audit_deep_iac_terraform_and_kubernetes_rules() -> None:
    """Verify deep Terraform (IAM *:*, S3 hardening, RDS encryption) and K8s (caps, runAsRoot, NetPol) checks."""
    from archsim.parsers.kubernetes import parse_kubernetes_text
    from archsim.parsers.terraform import parse_terraform_text

    tf_text = """
resource "aws_iam_policy" "admin_wild" {
  name   = "admin-wild"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "raw_logs" {
  bucket = "corp-raw-logs"
}

resource "aws_db_instance" "orders" {
  identifier          = "orders-db"
  engine              = "postgres"
  storage_encrypted   = false
  publicly_accessible = true
}
"""
    tf_spec = parse_terraform_text(tf_text, name="DeepIaCTF")
    tf_report = run_architecture_audit(tf_spec, fail_on="high", use_llm=False)
    tf_rids = {f.rule_id for f in tf_report.findings}
    assert "ARCHSIM-IAC-001" in tf_rids
    assert "ARCHSIM-IAC-002" in tf_rids
    assert "ARCHSIM-IAC-005" in tf_rids

    k8s_text = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-api
  namespace: payments
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/org/payment-api:1.0
          securityContext:
            runAsUser: 0
            capabilities:
              add: ["SYS_ADMIN"]
"""
    k8s_spec = parse_kubernetes_text(k8s_text, name="DeepIaCK8s")
    k8s_report = run_architecture_audit(k8s_spec, fail_on="high", use_llm=False)
    k8s_rids = {f.rule_id for f in k8s_report.findings}
    assert "ARCHSIM-MISC-004" in k8s_rids
    assert "ARCHSIM-IAC-003" in k8s_rids
    assert "ARCHSIM-IAC-004" in k8s_rids


