from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field

from archsim import __version__
from archsim.llm.client import LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    NetworkZone,
)
from archsim.security.verifier import VerificationReport, verify_topology
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.graph_path import find_attack_paths, resolve_edge_port

AuditSeverity = Literal["critical", "high", "medium", "low", "info"]
FailOnLevel = Literal["critical", "high", "medium", "low", "none"]

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_SARIF_LEVEL: dict[AuditSeverity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SENSITIVE_DATA_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DATABASE,
        AssetType.OBJECT_STORAGE,
        AssetType.DATA_WAREHOUSE,
        AssetType.SECRETS_MANAGER,
        AssetType.CACHE,
        AssetType.ACTIVE_DIRECTORY,
    }
)

_ALLOWED_PUBLIC_EDGE_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.WAF,
        AssetType.CDN,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.DNS,
        AssetType.IDP_SSO,
        AssetType.FIREWALL,
        AssetType.VPN,
    }
)

_RESTRICTED_PUBLIC_MGMT_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.BASTION,
        AssetType.KUBERNETES,
        AssetType.CICD,
    }
)

_CROWN_JEWEL_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DATABASE,
        AssetType.DATA_WAREHOUSE,
        AssetType.OBJECT_STORAGE,
        AssetType.SECRETS_MANAGER,
    }
)

_INSPECTION_BARRIER_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.WAF,
        AssetType.FIREWALL,
        AssetType.API_GATEWAY,
    }
)

_SENSITIVE_PORTS: frozenset[int] = frozenset({22, 3389, 445, 2375, 5432, 3306, 6379})


class AuditFinding(BaseModel):
    """Single actionable security finding produced by `run_architecture_audit`."""

    rule_id: str
    severity: AuditSeverity
    title: str
    target: str
    category: Literal[
        "invariant",
        "exposure",
        "misconfiguration",
        "vulnerability",
        "attack_path",
        "network_policy",
    ]
    description: str
    remediation: str
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    fix_snippet: str | None = None


class AttackPathSummary(BaseModel):
    """Summarized multi-hop attack path discovered over the topology graph."""

    entrypoint: str
    target: str
    target_type: str
    is_crown_jewel: bool
    hops: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)


class AuditReport(BaseModel):
    """Full CI/CD security gate audit report for an ArchitectureSpec."""

    architecture_name: str
    source_format: str
    component_count: int
    edge_count: int
    risk_score: int = Field(default=0, ge=0, le=100)
    fail_on: FailOnLevel = "high"
    passed: bool
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[AuditFinding] = Field(default_factory=list)
    attack_paths: list[AttackPathSummary] = Field(default_factory=list)
    verification: VerificationReport
    llm_review: str | None = None


def _is_crown_jewel(comp: InfraComponent) -> bool:
    return comp.criticality == "tier0_crown_jewel" or comp.type in _CROWN_JEWEL_TYPES


def _check_component_exposure_and_cves(
    comp: InfraComponent,
    findings: list[AuditFinding],
    risky_comp_ids: set[str],
) -> None:
    if comp.exposure == "public" and (
        comp.type in _SENSITIVE_DATA_TYPES
        or (comp.criticality == "tier0_crown_jewel" and comp.type not in _ALLOWED_PUBLIC_EDGE_TYPES)
    ):
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-EXP-001",
                severity="critical",
                title=f"Sensitive or Tier-0 asset '{comp.id}' is publicly exposed",
                target=comp.id,
                category="exposure",
                description=(
                    f"Component '{comp.name}' ({comp.type.value}, criticality={comp.criticality or 'unspecified'}) "
                    f"is marked exposure='public' in zone '{comp.zone.value}'."
                ),
                remediation=(
                    "Move the asset to a private/data subnet, set exposure='restricted' (or 'internal'), "
                    "and front access with WAF/API Gateway/Bastion controls."
                ),
                mitre_techniques=["T1190", "T1530"],
                evidence={"type": comp.type.value, "zone": comp.zone.value, "exposure": comp.exposure},
                fix_snippet=(
                    f"# Topology / Terraform remediation for {comp.id}\n"
                    f"components:\n"
                    f"  - id: {comp.id}\n"
                    f"    type: {comp.type.value}\n"
                    f"    zone: data\n"
                    f"    exposure: restricted\n"
                    f"# Terraform RDS example:\n"
                    f"publicly_accessible = false"
                ),
            )
        )
    elif comp.exposure == "public" and comp.type in _RESTRICTED_PUBLIC_MGMT_TYPES:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-EXP-002",
                severity="high",
                title=f"Management/orchestration asset '{comp.id}' is publicly exposed",
                target=comp.id,
                category="exposure",
                description=(
                    f"Component '{comp.name}' ({comp.type.value}) is directly exposed to the internet."
                ),
                remediation=(
                    "Restrict ingress behind VPN/Zero-Trust proxy, disable public endpoint access, "
                    "and enforce MFA + IP allow-listing."
                ),
                mitre_techniques=["T1133", "T1190"],
                evidence={"type": comp.type.value, "zone": comp.zone.value, "exposure": comp.exposure},
                fix_snippet=(
                    f"# Terraform EKS / Management endpoint hardening ({comp.id})\n"
                    f"vpc_config {{\n"
                    f"  endpoint_private_access = true\n"
                    f"  endpoint_public_access  = false\n"
                    f"}}"
                ),
            )
        )

    if comp.vulnerabilities:
        cve_items = [v for v in comp.vulnerabilities if str(v).upper().startswith("CVE-")]
        advisory_items = [v for v in comp.vulnerabilities if not str(v).upper().startswith("CVE-")]
        if cve_items:
            risky_comp_ids.add(comp.id)
            sev: AuditSeverity = (
                "critical"
                if (comp.exposure == "public" or comp.criticality == "tier0_crown_jewel")
                else "high"
            )
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-CVE-001",
                    severity=sev,
                    title=f"Known CVEs on '{comp.id}' ({len(cve_items)} CVE(s))",
                    target=comp.id,
                    category="vulnerability",
                    description=(
                        f"Component '{comp.name}' ({comp.type.value}, exposure={comp.exposure}) "
                        f"lists unresolved CVE(s): {', '.join(cve_items)}."
                    ),
                    remediation=(
                        "Patch/upgrade affected software to fixed versions and apply compensating WAF "
                        "or network segmentation rules until patched."
                    ),
                    mitre_techniques=["T1190", "T1203"],
                    evidence={"vulnerabilities": list(cve_items), "exposure": comp.exposure},
                    fix_snippet=(
                        f"# Patch & virtual-patch plan for {comp.id}\n"
                        f"# CVEs: {', '.join(cve_items)}\n"
                        f"# 1) Upgrade container image / engine_version to patched release\n"
                        f"# 2) Remove patched CVE IDs from inventory & enable WAF managed rules"
                    ),
                )
            )
        if advisory_items:
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-MISC-ADV",
                    severity="medium",
                    title=f"Security configuration advisories on '{comp.id}' ({len(advisory_items)})",
                    target=comp.id,
                    category="misconfiguration",
                    description=(
                        f"Component '{comp.name}' ({comp.type.value}, exposure={comp.exposure}) "
                        f"has configuration advisory flag(s): {', '.join(advisory_items)}."
                    ),
                    remediation="Review and harden the flagged settings (MFA, encryption, least-privilege IAM, logging).",
                    mitre_techniques=["T1078", "T1552"],
                    evidence={"advisories": list(advisory_items), "exposure": comp.exposure},
                )
            )


def _check_component_misconfigs(
    comp: InfraComponent,
    findings: list[AuditFinding],
    risky_comp_ids: set[str],
) -> None:
    meta = comp.metadata or {}

    if (
        meta.get("imds_v1") is True
        or meta.get("imds_v2_required") is False
        or str(meta.get("http_tokens", "")).lower() == "optional"
    ):
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-001",
                severity="high",
                title=f"IMDSv1 enabled on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Component '{comp.id}' allows IMDSv1 (http_tokens=optional), enabling SSRF-to-IAM "
                    "credential theft."
                ),
                remediation="Enforce IMDSv2 by setting metadata_options.http_tokens = 'required'.",
                mitre_techniques=["T1552.005"],
                evidence={"imds_v1": meta.get("imds_v1"), "http_tokens": meta.get("http_tokens")},
                fix_snippet=(
                    f'resource "aws_instance" "{comp.id.replace("-", "_")}" {{\n'
                    f"  metadata_options {{\n"
                    f'    http_endpoint               = "enabled"\n'
                    f'    http_tokens                 = "required" # Enforce IMDSv2\n'
                    f"    http_put_response_hop_limit = 1\n"
                    f"  }}\n"
                    f"}}"
                ),
            )
        )

    if meta.get("mfa_enforced") is False or meta.get("mfa_disabled") is True:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-002",
                severity="high",
                title=f"MFA not enforced on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Component '{comp.id}' disables or does not enforce MFA, leaving accounts exposed "
                    "to credential stuffing and phishing."
                ),
                remediation="Enforce phishing-resistant MFA (FIDO2/WebAuthn) for all users and privileged roles.",
                mitre_techniques=["T1078"],
                evidence={"mfa_enforced": meta.get("mfa_enforced"), "mfa_disabled": meta.get("mfa_disabled")},
                fix_snippet=(
                    f"# IdP MFA Policy ({comp.id})\n"
                    f"metadata:\n"
                    f"  mfa_enforced: true\n"
                    f"  mfa_factors: [fido2_webauthn, totp]"
                ),
            )
        )

    acl_val = str(meta.get("acl", "")).lower()
    if (
        meta.get("public_access") is True
        or meta.get("public_bucket") is True
        or acl_val in ("public-read", "public-read-write")
        or meta.get("block_public_access") is False
    ):
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-003",
                severity="critical",
                title=f"Public storage access enabled on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Storage resource '{comp.id}' allows public access (acl={acl_val or 'public_access=true'})."
                ),
                remediation="Enable Block Public Access and apply a least-privilege private bucket policy.",
                mitre_techniques=["T1530"],
                evidence={
                    "public_access": meta.get("public_access"),
                    "acl": meta.get("acl"),
                    "block_public_access": meta.get("block_public_access"),
                },
                fix_snippet=(
                    f'resource "aws_s3_bucket_public_access_block" "{comp.id.replace("-", "_")}" {{\n'
                    f"  bucket                  = aws_s3_bucket.{comp.id.replace('-', '_')}.id\n"
                    f"  block_public_acls       = true\n"
                    f"  block_public_policy     = true\n"
                    f"  ignore_public_acls      = true\n"
                    f"  restrict_public_buckets = true\n"
                    f"}}"
                ),
            )
        )

    raw_risks = meta.get("security_risks")
    risks: set[str] = (
        {str(x).lower() for x in raw_risks}
        if isinstance(raw_risks, (list, tuple, set))
        else set()
    )
    if (
        meta.get("privileged") is True
        or meta.get("run_as_root") is True
        or meta.get("host_network") is True
        or bool(risks & {"privileged", "run_as_root", "runasroot", "host_network", "hostnetwork", "host_pid", "hostpid"})
    ):
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-004",
                severity="high",
                title=f"Privileged workload configuration on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Workload '{comp.id}' runs with elevated container/host privileges "
                    "(privileged/run_as_root/host_network/host_pid)."
                ),
                remediation=(
                    "Drop privileged/hostNetwork flags, set runAsNonRoot: true, and enforce "
                    "Pod Security Standards 'restricted'."
                ),
                mitre_techniques=["T1611"],
                evidence={
                    "privileged": meta.get("privileged"),
                    "run_as_root": meta.get("run_as_root"),
                    "host_network": meta.get("host_network"),
                    "security_risks": sorted(risks),
                },
                fix_snippet=(
                    f"# Kubernetes Pod securityContext ({comp.id})\n"
                    f"spec:\n"
                    f"  hostNetwork: false\n"
                    f"  containers:\n"
                    f"    - name: {comp.id}\n"
                    f"      securityContext:\n"
                    f"        privileged: false\n"
                    f"        runAsNonRoot: true\n"
                    f"        allowPrivilegeEscalation: false\n"
                    f"        capabilities:\n"
                    f"          drop: [\"ALL\"]"
                ),
            )
        )

    if "docker_sock" in risks or "docker_sock_mount" in comp.vulnerabilities:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-006",
                severity="critical",
                title=f"Host Docker socket mounted into '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Workload '{comp.id}' mounts /var/run/docker.sock, enabling trivial container "
                    "escape to full host root control."
                ),
                remediation=(
                    "Remove the /var/run/docker.sock mount and use rootless builds (BuildKit/Kaniko) "
                    "or a narrowly scoped Docker socket proxy."
                ),
                mitre_techniques=["T1611"],
                evidence={"security_risks": sorted(risks), "vulnerabilities": list(comp.vulnerabilities)},
                fix_snippet=(
                    f"# Remove docker.sock volume mount from {comp.id}\n"
                    f"services:\n"
                    f"  {comp.id}:\n"
                    f"    volumes: [] # Do NOT mount /var/run/docker.sock\n"
                    f"    security_opt:\n"
                    f"      - no-new-privileges:true"
                ),
            )
        )

    if comp.tags.get("rbac_overprivileged") == "true" or bool(meta.get("overprivileged_bindings")):
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-007",
                severity="high",
                title=f"Over-privileged Kubernetes RBAC binding on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Component '{comp.id}' is associated with overly permissive RBAC Role/ClusterRole "
                    "bindings (e.g. wildcard verbs/resources or cluster-admin)."
                ),
                remediation=(
                    "Replace ClusterRoleBinding/wildcard rules with namespace-scoped Roles granting "
                    "only the minimum required verbs and resources."
                ),
                mitre_techniques=["T1078.004"],
                evidence={"rbac_overprivileged": comp.tags.get("rbac_overprivileged")},
                fix_snippet=(
                    f"# Least-privilege Kubernetes Role example ({comp.id})\n"
                    f"apiVersion: rbac.authorization.k8s.io/v1\n"
                    f"kind: Role\n"
                    f"metadata:\n"
                    f"  name: {comp.id}-readonly\n"
                    f"rules:\n"
                    f"  - apiGroups: [\"\"]\n"
                    f"    resources: [\"configmaps\"]\n"
                    f"    verbs: [\"get\", \"list\"]"
                ),
            )
        )

    if meta.get("encrypted") is False or meta.get("tls_enabled") is False:
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-MISC-005",
                severity="medium",
                title=f"Encryption/TLS disabled on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=f"Component '{comp.id}' disables encryption at rest or TLS in transit.",
                remediation="Enable encryption at rest (KMS/AES-256) and enforce TLS 1.2+ in transit.",
                mitre_techniques=["T1040"],
                evidence={"encrypted": meta.get("encrypted"), "tls_enabled": meta.get("tls_enabled")},
                fix_snippet=(
                    f"# Enable encryption at rest & TLS 1.2+ ({comp.id})\n"
                    f"storage_encrypted = true\n"
                    f"tls_enabled       = true\n"
                    f"min_tls_version   = \"TLS1_2\""
                ),
            )
        )

    if meta.get("wildcard_iam_policy") is True:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-IAC-001",
                severity="critical",
                title=f"Wildcard IAM policy (*:*) detected on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"IAM resource '{comp.id}' grants Effect=Allow with wildcard Action and Resource ('*'), "
                    "allowing full privilege escalation across the account."
                ),
                remediation="Scope IAM Action and Resource statements strictly to least-privilege ARNs.",
                mitre_techniques=["T1078.004", "T1098"],
                evidence={"wildcard_iam_policy": True},
                fix_snippet=(
                    f'resource "aws_iam_policy" "{comp.id.replace("-", "_")}" {{\n'
                    f"  policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [{{\n"
                    f'      Effect   = "Allow"\n'
                    f'      Action   = ["s3:GetObject"]\n'
                    f'      Resource = ["arn:aws:s3:::my-bucket/prefix/*"]\n'
                    f"    }}]\n"
                    f"  }})\n"
                    f"}}"
                ),
            )
        )

    if (
        meta.get("s3_encryption_disabled") is True
        or meta.get("s3_versioning_disabled") is True
        or meta.get("s3_public_access_block_missing") is True
    ):
        missing_controls = [
            label
            for flag, label in (
                ("s3_encryption_disabled", "SSE encryption"),
                ("s3_versioning_disabled", "versioning"),
                ("s3_public_access_block_missing", "Public Access Block"),
            )
            if meta.get(flag) is True
        ]
        risky_comp_ids.add(comp.id)
        s3_res = comp.id.replace("-", "_")
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-IAC-002",
                severity="high",
                title=f"S3 hardening controls missing on '{comp.id}' ({', '.join(missing_controls)})",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Object storage bucket '{comp.id}' is missing required IaC hardening control(s): "
                    f"{', '.join(missing_controls)}."
                ),
                remediation="Enable SSE-KMS/AES256 encryption, bucket versioning, and all four Public Access Block flags.",
                mitre_techniques=["T1530", "T1485"],
                evidence={"missing_controls": missing_controls},
                fix_snippet=(
                    f'resource "aws_s3_bucket_server_side_encryption_configuration" "{s3_res}" {{\n'
                    f"  bucket = aws_s3_bucket.{s3_res}.id\n"
                    f"  rule {{ apply_server_side_encryption_by_default {{ sse_algorithm = \"AES256\" }} }}\n"
                    f"}}\n"
                    f'resource "aws_s3_bucket_public_access_block" "{s3_res}" {{\n'
                    f"  bucket                  = aws_s3_bucket.{s3_res}.id\n"
                    f"  block_public_acls       = true\n"
                    f"  block_public_policy     = true\n"
                    f"  ignore_public_acls      = true\n"
                    f"  restrict_public_buckets = true\n"
                    f"}}"
                ),
            )
        )

    if meta.get("dangerous_capabilities") is True or "dangerous_capabilities" in risks:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-IAC-003",
                severity="high",
                title=f"Dangerous Linux capabilities added on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Container workload '{comp.id}' adds elevated Linux capabilities "
                    "(e.g. SYS_ADMIN, NET_ADMIN, ALL), risking container escape."
                ),
                remediation="Drop ALL capabilities and add back only strictly required minimal capabilities.",
                mitre_techniques=["T1611"],
                evidence={"dangerous_capabilities": True},
                fix_snippet=(
                    f"# Drop dangerous capabilities ({comp.id})\n"
                    f"securityContext:\n"
                    f"  capabilities:\n"
                    f'    drop: ["ALL"]'
                ),
            )
        )

    if meta.get("missing_network_policy") is True:
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-IAC-004",
                severity="medium",
                title=f"Missing Kubernetes NetworkPolicy in namespace for '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Workload '{comp.id}' resides in namespace '{meta.get('namespace', 'default')}' "
                    "which has no NetworkPolicy restricting lateral pod-to-pod traffic."
                ),
                remediation="Apply a default-deny ingress/egress NetworkPolicy and explicitly allow required ports.",
                mitre_techniques=["T1021", "T1046"],
                evidence={"namespace": meta.get("namespace", "default"), "missing_network_policy": True},
                fix_snippet=(
                    f"apiVersion: networking.k8s.io/v1\n"
                    f"kind: NetworkPolicy\n"
                    f"metadata:\n"
                    f"  name: default-deny-{meta.get('namespace', 'default')}\n"
                    f"  namespace: {meta.get('namespace', 'default')}\n"
                    f"spec:\n"
                    f"  podSelector: {{}}\n"
                    f"  policyTypes: [Ingress, Egress]"
                ),
            )
        )

    if meta.get("db_unencrypted") is True:
        risky_comp_ids.add(comp.id)
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-IAC-005",
                severity="high",
                title=f"Database storage encryption disabled on '{comp.id}'",
                target=comp.id,
                category="misconfiguration",
                description=(
                    f"Database resource '{comp.id}' sets storage_encrypted = false, exposing backups "
                    "and snapshots if storage credentials are compromised."
                ),
                remediation="Set storage_encrypted = true and attach a customer-managed KMS key.",
                mitre_techniques=["T1005", "T1530"],
                evidence={"db_unencrypted": True, "encrypted": meta.get("encrypted")},
                fix_snippet=(
                    f'resource "aws_db_instance" "{comp.id.replace("-", "_")}" {{\n'
                    f"  storage_encrypted = true\n"
                    f"  kms_key_id        = aws_kms_key.rds.arn\n"
                    f"}}"
                ),
            )
        )


def _check_network_edges(
    spec: ArchitectureSpec,
    comp_by_id: dict[str, InfraComponent],
    findings: list[AuditFinding],
) -> None:
    for edge in spec.edges:
        src = comp_by_id.get(edge.source)
        dst = comp_by_id.get(edge.target)
        if src is None or dst is None:
            continue
        edge_label = f"{edge.source}->{edge.target}"

        if (
            (src.exposure == "public" or src.zone == NetworkZone.DMZ)
            and dst.zone in (NetworkZone.DATA, NetworkZone.PRIVATE_APP)
            and edge.allowed_ports
        ):
            risky_ports = sorted(
                p
                for p in edge.allowed_ports
                if p in _SENSITIVE_PORTS and not (p == 22 and dst.type == AssetType.BASTION)
            )
            if risky_ports:
                findings.append(
                    AuditFinding(
                        rule_id="ARCHSIM-SG-001",
                        severity="high",
                        title=f"Sensitive ports exposed across perimeter edge '{edge_label}'",
                        target=edge_label,
                        category="network_policy",
                        description=(
                            f"Edge '{edge_label}' permits sensitive admin/data port(s) {risky_ports} "
                            f"from {src.zone.value}/{src.exposure} directly into {dst.zone.value}."
                        ),
                        remediation=(
                            "Remove direct admin/database ports from perimeter Security Groups / NetworkPolicies "
                            "and route traffic via application tier or Bastion/VPN."
                        ),
                        mitre_techniques=["T1021"],
                        evidence={"ports": risky_ports, "protocol": edge.protocol},
                        fix_snippet=(
                            f"# Restrict perimeter edge {edge.source} -> {edge.target}\n"
                            f"# Remove direct ports {risky_ports}; route via app tier / Bastion:\n"
                            f'resource "aws_security_group_rule" "allow_app_only" {{\n'
                            f'  type                     = "ingress"\n'
                            f"  from_port                = {risky_ports[0]}\n"
                            f"  to_port                  = {risky_ports[0]}\n"
                            f'  protocol                 = "tcp"\n'
                            f"  source_security_group_id = aws_security_group.private_app.id\n"
                            f"}}"
                        ),
                    )
                )
        elif not edge.allowed_ports and (dst.zone == NetworkZone.DATA or dst.criticality == "tier0_crown_jewel"):
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-SG-002",
                    severity="low",
                    title=f"Missing explicit allowed_ports policy on edge '{edge_label}'",
                    target=edge_label,
                    category="network_policy",
                    description=(
                        f"Edge '{edge_label}' targets sensitive zone/asset '{dst.id}' without explicit "
                        "allowed_ports restrictions."
                    ),
                    remediation="Specify least-privilege allowed_ports in Security Group / NetworkPolicy definitions.",
                    mitre_techniques=["T1021"],
                    evidence={"protocol": edge.protocol, "dst_zone": dst.zone.value},
                )
            )


_EXTERNAL_SAAS_VENDORS: frozenset[str] = frozenset(
    {
        "okta",
        "crowdstrike_falcon",
        "github_actions",
        "github",
        "proofpoint",
        "azure_ad",
        "entra_id",
        "google_workspace",
        "microsoft_365",
    }
)


def _check_architectural_realism(
    spec: ArchitectureSpec,
    comp_by_id: dict[str, InfraComponent],
    findings: list[AuditFinding],
) -> None:
    """Detect unrealistic protocol/direction, SaaS zoning, or redundant tier modeling."""
    for edge in spec.edges:
        src = comp_by_id.get(edge.source)
        dst = comp_by_id.get(edge.target)
        if src is None or dst is None:
            continue
        proto = (edge.protocol or "").lower()
        ports = set(edge.allowed_ports or [])
        edge_label = f"{edge.source}->{edge.target}"

        if src.type == AssetType.EMAIL_GATEWAY and dst.type == AssetType.WORKSTATION and ("smtp" in proto or 25 in ports):
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-REALISM-001",
                    severity="medium",
                    title=f"Unrealistic direct SMTP delivery to workstations ('{edge_label}')",
                    target=edge_label,
                    category="misconfiguration",
                    description=(
                        f"Email gateway '{src.id}' connects directly to workstation '{dst.id}' over SMTP. "
                        "In real networks, email gateways deliver to a mail server/cloud mailbox, and "
                        "workstations fetch mail over HTTPS/IMAPS."
                    ),
                    remediation=(
                        "Reverse/update the client access edge to 'workstation -> email_gateway (https/443)' "
                        "or introduce a mail server tier between the email gateway and workstations."
                    ),
                    evidence={"protocol": edge.protocol, "allowed_ports": edge.allowed_ports},
                )
            )

        if src.type == AssetType.BASTION and dst.type == AssetType.KUBERNETES and ("ssh" in proto or 22 in ports):
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-REALISM-002",
                    severity="low",
                    title=f"Direct SSH from Bastion to Kubernetes cluster ('{edge_label}')",
                    target=edge_label,
                    category="misconfiguration",
                    description=(
                        f"Bastion '{src.id}' connects to Kubernetes '{dst.id}' over SSH. Modern K8s clusters "
                        "are administered via kubectl HTTPS (port 443) or cloud IAM/SSM rather than SSH."
                    ),
                    remediation="Change protocol to 'https' (allowed_ports: [443]) for kubectl API access.",
                    evidence={"protocol": edge.protocol, "allowed_ports": edge.allowed_ports},
                )
            )

        if src.type == AssetType.VPN and dst.type == AssetType.BASTION and ("443" in proto or (443 in ports and 22 not in ports)):
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-REALISM-003",
                    severity="low",
                    title=f"VPN to Bastion edge uses HTTPS/443 instead of SSH/22 ('{edge_label}')",
                    target=edge_label,
                    category="misconfiguration",
                    description=(
                        f"Edge '{edge_label}' uses port 443. Port 443 is typically the client-to-VPN tunnel, "
                        "whereas traffic from the VPN gateway to an SSH Bastion uses SSH (tcp/22)."
                    ),
                    remediation="Update the VPN -> Bastion edge to protocol 'ssh' with allowed_ports: [22].",
                    evidence={"protocol": edge.protocol, "allowed_ports": edge.allowed_ports},
                )
            )

    # Check SaaS vendors placed in internal corporate/management subnets
    for comp in spec.components:
        if comp.type == AssetType.WORKSTATION:
            continue
        vendor = (comp.vendor or "").lower()
        if vendor in _EXTERNAL_SAAS_VENDORS and comp.zone in (
            NetworkZone.CORPORATE,
            NetworkZone.MANAGEMENT,
            NetworkZone.PRIVATE_APP,
        ):
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-REALISM-004",
                    severity="low",
                    title=f"Cloud SaaS service '{comp.id}' placed in internal zone '{comp.zone.value}'",
                    target=comp.id,
                    category="misconfiguration",
                    description=(
                        f"'{comp.name}' (vendor={comp.vendor}) is a cloud-hosted SaaS platform, "
                        f"but is zoned under internal '{comp.zone.value}'."
                    ),
                    remediation="Move cloud SaaS services to zone 'cloud_control_plane' or 'internet' unless running a self-hosted on-prem runner/appliance.",
                    evidence={"vendor": comp.vendor, "zone": comp.zone.value},
                )
            )

    # Check K8s + redundant web_app/microservice overlap
    has_k8s = any(c.type == AssetType.KUBERNETES for c in spec.components)
    overlap_apps = [c.id for c in spec.components if c.type in (AssetType.WEB_APP, AssetType.MICROSERVICE)]
    if has_k8s and overlap_apps:
        findings.append(
            AuditFinding(
                rule_id="ARCHSIM-REALISM-005",
                severity="info",
                title="Kubernetes cluster co-exists with separate web_app/microservice server nodes",
                target=",".join(overlap_apps),
                category="misconfiguration",
                description=(
                    f"Both Kubernetes and separate app nodes ({', '.join(overlap_apps)}) are modeled. "
                    "If those apps run as pods inside Kubernetes, modeling them as separate server nodes is redundant."
                ),
                remediation="Keep separate web_app/microservice nodes only if they represent distinct legacy VMs outside Kubernetes.",
                evidence={"overlap_apps": overlap_apps},
            )
        )

    # Check isolated workstation when SSO or VPN exists
    ws_ids = {c.id for c in spec.components if c.type == AssetType.WORKSTATION}
    auth_gw_ids = {c.id for c in spec.components if c.type in (AssetType.IDP_SSO, AssetType.VPN)}
    if ws_ids and auth_gw_ids:
        connected_ws = any(
            (e.source in ws_ids and e.target in auth_gw_ids) or (e.target in ws_ids and e.source in auth_gw_ids)
            for e in spec.edges
        )
        if not connected_ws:
            findings.append(
                AuditFinding(
                    rule_id="ARCHSIM-REALISM-006",
                    severity="info",
                    title="Employee workstations are not connected to SSO/IdP or VPN",
                    target=",".join(sorted(ws_ids)),
                    category="misconfiguration",
                    description=(
                        "Workstation assets exist alongside IdP/SSO or VPN, but no edge models how employees "
                        "authenticate or connect remotely."
                    ),
                    remediation="Add 'workstation -> idp_sso (https/443)' and/or 'workstation -> vpn (https/443)' edges.",
                    evidence={"workstations": sorted(ws_ids), "gateways": sorted(auth_gw_ids)},
                )
            )


def _check_attack_paths(
    spec: ArchitectureSpec,
    findings: list[AuditFinding],
    risky_comp_ids: set[str],
) -> list[AttackPathSummary]:
    topo = TopologyContext(spec)
    raw_paths = find_attack_paths(topo, max_hops=5)
    barrier_protected_ids: set[str] = {
        edge.target
        for comp in spec.components
        if comp.type in _INSPECTION_BARRIER_TYPES
        for edge in topo.outgoing_edges.get(comp.id, [])
    }
    seen_pairs: set[tuple[str, str]] = set()
    summaries: list[AttackPathSummary] = []

    for path in raw_paths:
        start_comp = path[0][0]
        end_comp = path[-1][0]
        pair = (start_comp.id, end_comp.id)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)

        hops = [comp.id for comp, _ in path]
        ports = [
            resolve_edge_port(edge, comp)
            for comp, edge in path[1:]
            if edge is not None
        ]
        crown = _is_crown_jewel(end_comp)
        has_barrier = (
            any(comp.type in _INSPECTION_BARRIER_TYPES for comp, _ in path)
            or start_comp.id in barrier_protected_ids
        )
        has_risky_node = any(comp.id in risky_comp_ids for comp, _ in path)

        path_risk = 30
        if crown:
            path_risk += 30
        if start_comp.exposure == "public":
            path_risk += 15
        if not has_barrier:
            path_risk += 15
        if has_risky_node:
            path_risk += 15
        if len(hops) <= 2:
            path_risk += 10
        path_risk = min(100, path_risk)

        summaries.append(
            AttackPathSummary(
                entrypoint=start_comp.id,
                target=end_comp.id,
                target_type=end_comp.type.value,
                is_crown_jewel=crown,
                hops=hops,
                ports=ports,
                risk_score=path_risk,
            )
        )

        if crown:
            chain_str = " -> ".join(hops)
            ports_str = ", ".join(str(p) for p in ports) if ports else "unspecified"
            if len(hops) <= 2 and start_comp.exposure == "public" and not has_barrier:
                findings.append(
                    AuditFinding(
                        rule_id="ARCHSIM-PATH-001",
                        severity="high",
                        title=f"Direct public attack path to Crown Jewel '{end_comp.id}'",
                        target=f"{start_comp.id}->{end_comp.id}",
                        category="attack_path",
                        description=(
                            f"Short {len(hops)}-node path '{chain_str}' (ports: {ports_str}) reaches "
                            f"Crown Jewel '{end_comp.id}' from public entrypoint '{start_comp.id}' "
                            "without WAF/Firewall/API Gateway mediation."
                        ),
                        remediation=(
                            "Insert WAF/API Gateway/application tier segmentation and restrict direct ingress "
                            "to Crown Jewel assets."
                        ),
                        mitre_techniques=["T1190", "T1021"],
                        evidence={"hops": hops, "ports": ports},
                        fix_snippet=(
                            f"# Insert WAF & app mediation before {end_comp.id}\n"
                            f"edges:\n"
                            f"  - {{source: {start_comp.id}, target: edge-waf, protocol: https, allowed_ports: [443]}}\n"
                            f"  - {{source: edge-waf, target: web-api, protocol: https, allowed_ports: [8443]}}\n"
                            f"  - {{source: web-api, target: {end_comp.id}, protocol: tls, allowed_ports: [{ports[0] if ports else 5432}]}}"
                        ),
                    )
                )
            elif len(hops) >= 3:
                sev: AuditSeverity
                if has_risky_node:
                    sev = "high"
                    suffix = " via vulnerable/misconfigured nodes."
                elif not has_barrier:
                    sev = "medium"
                    suffix = " without WAF/Firewall/API Gateway mediation."
                else:
                    sev = "info"
                    suffix = " (mediated by perimeter security controls)."
                findings.append(
                    AuditFinding(
                        rule_id="ARCHSIM-PATH-002",
                        severity=sev,
                        title=f"Multi-hop attack path reaches Crown Jewel '{end_comp.id}'",
                        target=f"{start_comp.id}->{end_comp.id}",
                        category="attack_path",
                        description=(
                            f"Reachable path '{chain_str}' (ports: {ports_str}) connects '{start_comp.id}' "
                            f"to Crown Jewel '{end_comp.id}'{suffix}"
                        ),
                        remediation=(
                            "Patch intermediate vulnerabilities, enforce least-privilege NetworkPolicies, "
                            "and monitor lateral transitions in SIEM."
                        ),
                        mitre_techniques=["T1021", "T1190"],
                        evidence={
                            "hops": hops,
                            "ports": ports,
                            "has_risky_node": has_risky_node,
                            "has_barrier": has_barrier,
                        },
                    )
                )

        if len(summaries) >= 8:
            break

    return summaries


def _generate_llm_review(
    spec: ArchitectureSpec,
    findings: list[AuditFinding],
    attack_paths: list[AttackPathSummary],
) -> str | None:
    cfg = LLMConfig.from_env()
    if cfg is None or not findings:
        return None
    compact_findings = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "target": f.target,
            "title": f.title,
        }
        for f in findings[:12]
    ]
    compact_paths = [
        {"hops": p.hops, "ports": p.ports, "crown_jewel": p.is_crown_jewel}
        for p in attack_paths[:5]
    ]
    try:
        client = OpenAICompatibleLLMClient(cfg)
        resp = client.complete_json(
            system_prompt=(
                "You are a senior cloud security architect reviewing a Shift-Left PR security gate report. "
                "Return JSON strictly as {\"review_markdown\": \"<concise prioritized remediation guide in markdown>\"}."
            ),
            user_prompt=json.dumps(
                {
                    "architecture": spec.name,
                    "findings": compact_findings,
                    "attack_paths": compact_paths,
                },
                ensure_ascii=False,
            ),
        )
        review = resp.get("review_markdown")
        return str(review).strip() if isinstance(review, str) and review.strip() else None
    except LLMError:
        return None


def run_architecture_audit(
    spec: ArchitectureSpec,
    *,
    fail_on: FailOnLevel = "high",
    use_llm: bool = False,
    source_file: str = "architecture",
) -> AuditReport:
    """Run formal invariants, exposure/CVE/misconfig checks, SG rules, and graph attack-path analysis."""
    del source_file
    verification = verify_topology(spec)
    findings: list[AuditFinding] = []
    risky_comp_ids: set[str] = set()

    for issue in verification.errors:
        findings.append(
            AuditFinding(
                rule_id=f"ARCHSIM-{issue.code}",
                severity="high",
                title=f"Topology invariant error ({issue.code})",
                target=issue.target,
                category="invariant",
                description=issue.message,
                remediation="Resolve the architectural invariant violation before deployment.",
                mitre_techniques=[],
            )
        )
    for issue in verification.warnings:
        findings.append(
            AuditFinding(
                rule_id=f"ARCHSIM-{issue.code}",
                severity="medium",
                title=f"Topology invariant warning ({issue.code})",
                target=issue.target,
                category="invariant",
                description=issue.message,
                remediation="Review network zoning, exposure, and security controls.",
                mitre_techniques=[],
            )
        )

    comp_by_id = {c.id: c for c in spec.components}
    for comp in spec.components:
        _check_component_exposure_and_cves(comp, findings, risky_comp_ids)
        _check_component_misconfigs(comp, findings, risky_comp_ids)

    _check_network_edges(spec, comp_by_id, findings)
    _check_architectural_realism(spec, comp_by_id, findings)
    attack_paths = _check_attack_paths(spec, findings, risky_comp_ids)

    findings.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.rule_id, f.target))

    counts = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    for f in findings:
        counts[f.severity] += 1
    counts["total"] = len(findings)

    risk_score = min(
        100,
        counts["critical"] * 30 + counts["high"] * 15 + counts["medium"] * 7 + counts["low"] * 2,
    )
    if fail_on == "none":
        passed = True
    else:
        threshold = _SEVERITY_RANK[fail_on]
        passed = not any(_SEVERITY_RANK[f.severity] >= threshold for f in findings)

    llm_review = _generate_llm_review(spec, findings, attack_paths) if use_llm else None

    return AuditReport(
        architecture_name=spec.name,
        source_format=spec.source_format,
        component_count=len(spec.components),
        edge_count=len(spec.edges),
        risk_score=risk_score,
        fail_on=fail_on,
        passed=passed,
        summary=counts,
        findings=findings,
        attack_paths=attack_paths,
        verification=verification,
        llm_review=llm_review,
    )


def format_audit_markdown(report: AuditReport) -> str:
    """Render an AuditReport as GitHub PR comment-ready Markdown."""
    status = "✅ PASSED" if report.passed else "❌ FAILED"
    s = report.summary
    lines = [
        f"## ArchSim Security Gate: {status}",
        "",
        f"- **Architecture:** `{report.architecture_name}` ({report.component_count} components, {report.edge_count} edges)",
        f"- **Risk Score:** `{report.risk_score}/100` | **Fail On:** `{report.fail_on}`",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {s.get('critical', 0)} | {s.get('high', 0)} | {s.get('medium', 0)} | {s.get('low', 0)} | {s.get('info', 0)} | {s.get('total', 0)} |",
        "",
    ]

    if report.attack_paths:
        lines.extend(["### Top Attack Paths", ""])
        for p in report.attack_paths:
            badge = " [Crown Jewel]" if p.is_crown_jewel else ""
            chain = " -> ".join(p.hops)
            ports = ", ".join(str(port) for port in p.ports) if p.ports else "n/a"
            lines.append(f"- `{chain}` (ports: `{ports}`, risk: `{p.risk_score}`){badge}")
        lines.append("")

    if report.findings:
        lines.extend(
            [
                "### Findings",
                "",
                "| Severity | Rule | Target | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            title = f.title.replace("|", "\\|")
            rem = f.remediation.replace("|", "\\|")
            target = f.target.replace("|", "\\|")
            lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | `{target}` | {title} | {rem} |")
        lines.append("")

        snippets = [f for f in report.findings if f.fix_snippet]
        if snippets:
            lines.extend(["### Suggested Fixes (IaC / Config)", ""])
            for f in snippets[:8]:
                import html as _html

                safe_target = _html.escape(f.target)
                fence = "hcl" if 'resource "' in (f.fix_snippet or "") else "yaml"
                lines.extend(
                    [
                        f"<details><summary><strong>{f.rule_id}</strong> — <code>{safe_target}</code> ({f.severity.upper()})</summary>",
                        "",
                        f"```{fence}",
                        f.fix_snippet or "",
                        "```",
                        "",
                        "</details>",
                        "",
                    ]
                )
    else:
        lines.extend(["### Findings", "", "No security findings detected.", ""])

    if report.llm_review:
        lines.extend(["### AI Remediation Summary", "", report.llm_review, ""])

    return "\n".join(lines).rstrip() + "\n"


def format_audit_sarif(report: AuditReport, *, artifact_uri: str = "architecture") -> dict[str, Any]:
    """Render an AuditReport as a SARIF v2.1.0 dictionary for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        level = _SARIF_LEVEL[f.severity]
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.category,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", f.category, *f.mitre_techniques],
                },
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.target}] {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "target": f.target,
                    "remediation": f.remediation,
                    "mitre_techniques": list(f.mitre_techniques),
                    **({"fix_snippet": f.fix_snippet} if f.fix_snippet else {}),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "archsim",
                        "version": __version__,
                        "informationUri": "https://github.com/jaewooli/ARCHSIM",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
