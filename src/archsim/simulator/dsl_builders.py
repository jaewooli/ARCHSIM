from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Literal

from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    NetworkZone,
    Severity,
)

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario, CustomScenarioStep

def _bounded_scenario_id(base_id: str, suffix: str) -> str:
    clean_suffix = re.sub(r"[^a-z0-9_-]+", "_", suffix.strip().lower()).strip("_-") or "v"
    max_base = max(2, 48 - len(clean_suffix) - 1)
    trimmed = base_id[:max_base].rstrip("_-")
    if len(trimmed) < 2:
        trimmed = "sc"
    return f"{trimmed}_{clean_suffix}"


def _bounded_scenario_name(base_name: str, suffix: str) -> str:
    max_base = max(1, 120 - len(suffix))
    trimmed = base_name[:max_base].rstrip()
    return f"{trimmed}{suffix}"



THREAT_GROUP_PROFILES: dict[str, dict[str, Any]] = {
    "scattered_spider": {
        "label": "Scattered Spider (SSO MFA Fatigue → Cloud IAM → Data Exfil)",
        "actor_category": ActorCategory.EXTERNAL_ATTACKER,
        "mitre_summary": ["T1110.003", "T1078.004", "T1552", "T1530"],
    },
    "teamtnt": {
        "label": "TeamTNT (Web/K8s RCE → IRSA Token Theft → CloudTrail Tamper)",
        "actor_category": ActorCategory.COMPROMISED_SERVICE,
        "mitre_summary": ["T1190", "T1552.005", "T1078.004", "T1562.008"],
    },
    "lockbit": {
        "label": "LockBit (VPN/Phishing → EDR Discovery → AD/DB Ransomware)",
        "actor_category": ActorCategory.COMPROMISED_ENDPOINT,
        "mitre_summary": ["T1110", "T1059.001", "T1021", "T1486"],
    },
    "lazarus": {
        "label": "Lazarus (Dev Phishing → CI/CD Tamper → Registry Poisoning → K8s)",
        "actor_category": ActorCategory.COMPROMISED_SERVICE,
        "mitre_summary": ["T1566", "T1195.002", "T1610", "T1071"],
    },
    "volt_typhoon": {
        "label": "Volt Typhoon (Edge VPN/FW Exploit → LotL Harvest → AD/Bastion → Staging)",
        "actor_category": ActorCategory.EXTERNAL_ATTACKER,
        "mitre_summary": ["T1190", "T1003.003", "T1021.004", "T1074.001"],
    },
    "midnight_blizzard": {
        "label": "Midnight Blizzard (SSO Password Spray → OAuth Replay → IAM/Email Exfil)",
        "actor_category": ActorCategory.EXTERNAL_ATTACKER,
        "mitre_summary": ["T1110.003", "T1078.004", "T1098.003", "T1114.002"],
    },
    "fin7": {
        "label": "FIN7 (Spearphish → PowerShell Dropper → Core Tier Pivot → DB Exfil)",
        "actor_category": ActorCategory.COMPROMISED_ENDPOINT,
        "mitre_summary": ["T1566.001", "T1059.001", "T1021", "T1041"],
    },
    "lapsus": {
        "label": "LAPSUS$ (Insider/Contractor SSO → Git/CI/CD → Secrets Vault → Bulk Exfil)",
        "actor_category": ActorCategory.INSIDER_THREAT,
        "mitre_summary": ["T1078", "T1213.003", "T1555", "T1567.002"],
    },
}


def _pick_step_log_source(comp: InfraComponent) -> LogSourceType:
    if comp.log_sources:
        return comp.log_sources[0]
    return LogSourceType.FIREWALL


def build_threat_group_scenario(
    threat_group: str,
    spec: ArchitectureSpec,
    *,
    execution_mode: str = "kill_chain",
    prompt: str = "",
) -> CustomAttackScenario:
    """Build a verified APT-profiled scenario grounded in actual topology assets with Fact-Chaining & bursts."""
    from archsim.simulator.dsl import (
        CustomAttackScenario,
        CustomScenarioStep,
        _clean_prompt_one_line,
        _infer_missing_movement_fields,
    )

    tg = threat_group.strip().lower()
    profile = THREAT_GROUP_PROFILES[tg]

    def _find(pref: list[AssetType], src: LogSourceType) -> tuple[str | None, LogSourceType]:
        for ptype in pref:
            for c in spec.components:
                if c.type == ptype and src in c.log_sources:
                    return c.id, src
        for ptype in pref:
            for c in spec.components:
                if c.type == ptype and c.log_sources:
                    return c.id, c.log_sources[0]
        for c in spec.components:
            if src in c.log_sources:
                return c.id, src
        first = spec.components[0]
        return first.id, _pick_step_log_source(first)

    steps: list[CustomScenarioStep] = []
    if tg == "scattered_spider":
        c1, s1 = _find([AssetType.IDP_SSO, AssetType.VPN, AssetType.WAF], LogSourceType.IDP_AUTH)
        c2, s2 = _find([AssetType.IDP_SSO, AssetType.VPN], LogSourceType.IDP_AUTH)
        c3, s3 = _find([AssetType.IAM, AssetType.SECRETS_MANAGER], LogSourceType.IAM_AUDIT)
        c4, s4 = _find([AssetType.OBJECT_STORAGE, AssetType.DATABASE, AssetType.DATA_WAREHOUSE], LogSourceType.STORAGE_ACCESS)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Credential Access", mitre_technique="T1110.003",
                event_type="mfa_push_fatigue", action="mfa_challenge_denied",
                outcome="failure", severity=Severity.MEDIUM, delay_seconds=0,
                burst_count=6, burst_interval_seconds=2,
                produces_facts=["mfa_fatigue_pressure"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "auth_method": "push_mfa"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Initial Access", mitre_technique="T1078.004",
                event_type="sso_mfa_bypass_login", action="sso_login",
                outcome="alert", severity=Severity.HIGH, delay_seconds=20,
                requires_facts=["mfa_fatigue_pressure"], produces_facts=["sso_session"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Privilege Escalation", mitre_technique="T1098.001",
                event_type="iam_role_assumption", action="sts:AssumeRole",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=35,
                requires_facts=["sso_session"], produces_facts=["temp_aws_creds"],
                details={"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Exfiltration", mitre_technique="T1530",
                event_type="bulk_cloud_exfiltration", action="GetObject",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["temp_aws_creds"],
                details={"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "bucket": "{bucket}"},
            ),
        ]
    elif tg == "teamtnt":
        c1, s1 = _find([AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP], LogSourceType.HTTP_ACCESS)
        c2, s2 = _find([AssetType.KUBERNETES, AssetType.MICROSERVICE], LogSourceType.K8S_AUDIT)
        c3, s3 = _find([AssetType.IAM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
        c4, s4 = _find([AssetType.IAM, AssetType.SIEM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1190",
                event_type="container_web_rce", action="exploit_rce",
                outcome="success", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["pod_foothold"],
                details={"src_ip": "{client_ip}", "http_method": "POST", "uri_path": "/api/v1/debug", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Credential Access", mitre_technique="T1552.005",
                event_type="irsa_token_read", action="get:serviceaccount_token",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=25,
                requires_facts=["pod_foothold"], produces_facts=["irsa_jwt"],
                details={"namespace": "{namespace}", "command_line": "cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Privilege Escalation", mitre_technique="T1078.004",
                event_type="assume_role_web_identity", action="sts:AssumeRoleWithWebIdentity",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=30,
                requires_facts=["irsa_jwt"], produces_facts=["temp_aws_creds"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Defense Evasion", mitre_technique="T1562.008",
                event_type="cloudtrail_stop_logging", action="StopLogging",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=40,
                requires_facts=["temp_aws_creds"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}"},
            ),
        ]
    elif tg == "lockbit":
        c1, s1 = _find([AssetType.VPN, AssetType.IDP_SSO, AssetType.EMAIL_GATEWAY], LogSourceType.VPN_AUTH)
        c2, s2 = _find([AssetType.WORKSTATION, AssetType.EDR], LogSourceType.EDR_PROCESS)
        c3, s3 = _find([AssetType.ACTIVE_DIRECTORY, AssetType.BASTION, AssetType.VM_SERVER], LogSourceType.SSH_AUTH)
        c4, s4 = _find([AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.WORKSTATION], LogSourceType.DB_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1110",
                event_type="vpn_credential_spray", action="vpn_auth_attempt",
                outcome="failure", severity=Severity.MEDIUM, delay_seconds=0,
                burst_count=6, burst_interval_seconds=2,
                produces_facts=["vpn_creds_found"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Execution", mitre_technique="T1059.001",
                event_type="ransomware_powershell_loader", action="powershell_exec",
                outcome="alert", severity=Severity.HIGH, delay_seconds=30,
                os_filter="windows",
                requires_facts=["vpn_creds_found"], produces_facts=["endpoint_foothold"],
                details={"parent_process": "explorer.exe", "parent_pid": "{parent_pid}", "command_line": "powershell -enc SQBFAFgA -w hidden", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Lateral Movement", mitre_technique="T1021",
                event_type="privileged_lateral_pivot", action="remote_admin_login",
                outcome="alert", severity=Severity.HIGH, delay_seconds=35,
                requires_facts=["endpoint_foothold"], produces_facts=["lateral_access"],
                details={"user": "{user}", "src_ip": "{client_ip}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Impact", mitre_technique="T1486",
                event_type="data_encryption_impact", action="mass_encrypt_or_drop",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["lateral_access"],
                details={"db_name": "{db_name}", "session_id": "{session_id}", "ransom_note": "Restore-My-Files.txt"},
            ),
        ]
    elif tg == "volt_typhoon":
        c1, s1 = _find([AssetType.VPN, AssetType.FIREWALL, AssetType.WAF, AssetType.LOAD_BALANCER], LogSourceType.VPN_AUTH)
        c2, s2 = _find([AssetType.BASTION, AssetType.VM_SERVER, AssetType.WORKSTATION, AssetType.EDR], LogSourceType.SSH_AUTH)
        c3, s3 = _find([AssetType.ACTIVE_DIRECTORY, AssetType.IDP_SSO, AssetType.BASTION, AssetType.VM_SERVER], LogSourceType.IDP_AUTH)
        c4, s4 = _find([AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.KUBERNETES, AssetType.VM_SERVER], LogSourceType.DB_AUDIT)
        s2_os: Literal["any", "windows", "macos", "linux"] = "linux" if s2.value.startswith("edr_") else "any"
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1190",
                event_type="edge_appliance_exploit", action="vpn_zero_day_entry",
                outcome="alert", severity=Severity.HIGH, delay_seconds=0,
                burst_count=4, burst_interval_seconds=2,
                produces_facts=["edge_foothold"],
                details={"src_ip": "{client_ip}", "session_id": "{session_id}", "user": "{user}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Credential Access", mitre_technique="T1003.003",
                event_type="lotl_credential_harvest", action="ntds_shadow_copy",
                outcome="alert", severity=Severity.HIGH, delay_seconds=45,
                os_filter=s2_os,
                requires_facts=["edge_foothold"], produces_facts=["stolen_ad_creds"],
                details={"session_id": "{session_id}", "command_line": "grep -i secret /etc/shadow" if s2_os == "linux" else "ntdsutil snapshot"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Lateral Movement", mitre_technique="T1021.004",
                event_type="lotl_admin_pivot", action="remote_admin_session",
                outcome="alert", severity=Severity.HIGH, delay_seconds=60,
                requires_facts=["stolen_ad_creds"], produces_facts=["admin_pivot"],
                details={"user": "{user}", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Collection", mitre_technique="T1074.001",
                event_type="stealth_data_staging", action="stage_archive",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=90,
                requires_facts=["admin_pivot"],
                details={"db_name": "{db_name}", "bucket": "{bucket}", "session_id": "{session_id}"},
            ),
        ]
    elif tg == "midnight_blizzard":
        c1, s1 = _find([AssetType.IDP_SSO, AssetType.VPN, AssetType.WAF], LogSourceType.IDP_AUTH)
        c2, s2 = _find([AssetType.IDP_SSO, AssetType.VPN], LogSourceType.IDP_AUTH)
        c3, s3 = _find([AssetType.IAM, AssetType.SECRETS_MANAGER, AssetType.EMAIL_GATEWAY], LogSourceType.IAM_AUDIT)
        c4, s4 = _find([AssetType.EMAIL_GATEWAY, AssetType.OBJECT_STORAGE, AssetType.DATABASE], LogSourceType.EMAIL_SECURITY)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Credential Access", mitre_technique="T1110.003",
                event_type="oauth_password_spray", action="auth_attempt",
                outcome="failure", severity=Severity.MEDIUM, delay_seconds=0,
                burst_count=7, burst_interval_seconds=2,
                produces_facts=["valid_sso_cred"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "auth_method": "password"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Initial Access", mitre_technique="T1078.004",
                event_type="rogue_oauth_app_login", action="oauth_token_exchange",
                outcome="alert", severity=Severity.HIGH, delay_seconds=30,
                requires_facts=["valid_sso_cred"], produces_facts=["oauth_token"],
                details={"user": "{user}", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Privilege Escalation", mitre_technique="T1098.003",
                event_type="cloud_app_permission_grant", action="add_app_role_assignment",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["oauth_token"], produces_facts=["app_mail_token"],
                details={"role_arn": "{assumed_role_arn}", "access_key_id": "{temp_access_key}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Exfiltration", mitre_technique="T1114.002",
                event_type="exec_mailbox_bulk_collection", action="graph_mail_export",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=60,
                requires_facts=["app_mail_token"],
                details={"user": "{user}", "bucket": "{bucket}", "session_id": "{session_id}"},
            ),
        ]
    elif tg == "fin7":
        c1, s1 = _find([AssetType.EMAIL_GATEWAY, AssetType.WORKSTATION], LogSourceType.EMAIL_SECURITY)
        c2, s2 = _find([AssetType.WORKSTATION, AssetType.EDR], LogSourceType.EDR_PROCESS)
        c3, s3 = _find([AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.MICROSERVICE, AssetType.BASTION], LogSourceType.K8S_AUDIT)
        c4, s4 = _find([AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.OBJECT_STORAGE], LogSourceType.DB_AUDIT)
        s2_os_f: Literal["any", "windows", "macos", "linux"] = "windows" if s2.value.startswith("edr_") else "any"
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1566.001",
                event_type="maldoc_phish_lure", action="deliver_attachment",
                outcome="alert", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["phish_opened"],
                details={"user": "{user}", "session_id": "{session_id}", "subject": "Vendor Payment Remittance"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Execution", mitre_technique="T1059.001",
                event_type="jscript_powershell_dropper", action="powershell_exec",
                outcome="alert", severity=Severity.HIGH, delay_seconds=25,
                os_filter=s2_os_f,
                requires_facts=["phish_opened"], produces_facts=["endpoint_beacon"],
                details={"parent_process": "winword.exe", "command_line": "powershell.exe -nop -w hidden -enc JABj", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Lateral Movement", mitre_technique="T1021",
                event_type="payment_app_tier_pivot", action="remote_service_exec",
                outcome="alert", severity=Severity.HIGH, delay_seconds=40,
                requires_facts=["endpoint_beacon"], produces_facts=["payment_tier_access"],
                details={"namespace": "{namespace}", "service": "{service}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Exfiltration", mitre_technique="T1041",
                event_type="cardholder_db_exfil", action="bulk_select_exfil",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["payment_tier_access"],
                details={"db_name": "{db_name}", "query": "SELECT pan_masked, customer_id FROM transactions LIMIT 50000;", "session_id": "{session_id}"},
            ),
        ]
    elif tg == "lapsus":
        c1, s1 = _find([AssetType.IDP_SSO, AssetType.VPN, AssetType.WORKSTATION], LogSourceType.IDP_AUTH)
        c2, s2 = _find([AssetType.GIT_REPO, AssetType.CICD, AssetType.BASTION, AssetType.VM_SERVER], LogSourceType.CICD_AUDIT)
        c3, s3 = _find([AssetType.SECRETS_MANAGER, AssetType.IAM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
        c4, s4 = _find([AssetType.OBJECT_STORAGE, AssetType.DATABASE, AssetType.DATA_WAREHOUSE], LogSourceType.STORAGE_ACCESS)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1078",
                event_type="contractor_sso_takeover", action="sso_login",
                outcome="alert", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["insider_sso"],
                details={"user": "{user}", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Collection", mitre_technique="T1213.003",
                event_type="source_code_bulk_clone", action="git_clone_all",
                outcome="alert", severity=Severity.HIGH, delay_seconds=30,
                requires_facts=["insider_sso"], produces_facts=["repo_secrets"],
                details={"user": "{user}", "service": "{service}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Credential Access", mitre_technique="T1555",
                event_type="vault_secrets_dump", action="GetSecretValue",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=35,
                requires_facts=["repo_secrets"], produces_facts=["prod_secrets"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Exfiltration", mitre_technique="T1567.002",
                event_type="extortion_bulk_exfil", action="GetObject",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=40,
                requires_facts=["prod_secrets"],
                details={"bucket": "{bucket}", "db_name": "{db_name}", "session_id": "{session_id}"},
            ),
        ]
    else:  # lazarus
        c1, s1 = _find([AssetType.EMAIL_GATEWAY, AssetType.WORKSTATION], LogSourceType.EMAIL_SECURITY)
        c2, s2 = _find([AssetType.CICD, AssetType.GIT_REPO, AssetType.WORKSTATION, AssetType.BASTION], LogSourceType.CICD_AUDIT)
        c3, s3 = _find([AssetType.CONTAINER_REGISTRY, AssetType.CICD, AssetType.ACTIVE_DIRECTORY, AssetType.VM_SERVER, AssetType.WEB_APP], LogSourceType.CICD_AUDIT)
        c4, s4 = _find([AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.VM_SERVER], LogSourceType.K8S_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1566",
                event_type="developer_spearphish", action="deliver_malicious_link",
                outcome="alert", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["dev_session"],
                details={"user": "{user}", "session_id": "{session_id}", "subject": "Urgent Repo Access Audit"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Persistence", mitre_technique="T1195.002",
                event_type="cicd_workflow_tamper", action="modify_pipeline_yaml",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=35,
                requires_facts=["dev_session"], produces_facts=["poisoned_pipeline"],
                details={"user": "{user}", "session_id": "{session_id}", "workflow": ".github/workflows/deploy.yml"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Execution", mitre_technique="T1610",
                event_type="malicious_image_push", action="ecr:PutImage",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=30,
                requires_facts=["poisoned_pipeline"], produces_facts=["poisoned_image"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}", "image_tag": "prod-latest"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Command and Control", mitre_technique="T1071",
                event_type="compromised_pod_deploy", action="create:deployment",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=40,
                requires_facts=["poisoned_image"],
                details={"namespace": "{namespace}", "service": "{service}", "session_id": "{session_id}", "access_key_id": "{temp_access_key}"},
            ),
        ]

    eff_actor_cat: ActorCategory = profile["actor_category"]
    if execution_mode == "atomic":
        # Stratus Red Team style: focus on the highest-signal single TTP step
        atomic_step = steps[min(2, len(steps) - 1)].model_copy(update={"delay_seconds": 0, "requires_facts": []})
        steps = [atomic_step]
        target_comp = next((c for c in spec.components if c.id == atomic_step.target_component), None)
        if target_comp is not None and not (
            target_comp.exposure == "public" or target_comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET)
        ):
            eff_actor_cat = ActorCategory.INSIDER_THREAT

    title_suffix = " (Atomic TTP)" if execution_mode == "atomic" else ""
    cleaned_desc = _clean_prompt_one_line(prompt)
    enriched_steps = _infer_missing_movement_fields(steps, spec, actor_category=eff_actor_cat)
    return CustomAttackScenario(
        id=f"apt_{tg}_{execution_mode}",
        name=f"{profile['label']}{title_suffix}",
        description=(cleaned_desc or f"Adversary emulation profile for {tg} grounded in {spec.name}."),
        actor_category=eff_actor_cat,
        steps=enriched_steps,
    )


# Asset-specific hop profiles so build_attack_path_scenario emits authentic TTPs per component type
_ASSET_HOP_PROFILES: dict[AssetType, dict[str, Any]] = {
    AssetType.CDN: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "edge_cache_probe",
        "action": "http_request_anomaly",
        "burst": 3,
        "produces": "edge_bypass",
        "details": {"http_method": "GET", "uri_path": "/api/v1/health"},
    },
    AssetType.WAF: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "waf_bypass_exploit",
        "action": "http_post_bypass",
        "burst": 3,
        "produces": "waf_bypass",
        "details": {"http_method": "POST", "uri_path": "/api/v1/login"},
    },
    AssetType.FIREWALL: {
        "tactic": "Reconnaissance",
        "technique": "T1046",
        "event_type": "perimeter_port_probe",
        "action": "syn_scan_traverse",
        "burst": 4,
        "produces": "perimeter_entry",
        "details": {"bytes_in": 1024},
    },
    AssetType.LOAD_BALANCER: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "alb_forwarded_exploit",
        "action": "http_post",
        "burst": 2,
        "produces": "app_entry",
        "details": {"http_method": "POST", "uri_path": "/api/v1/proxy"},
    },
    AssetType.API_GATEWAY: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "api_ssrf_exploit",
        "action": "http_post_ssrf",
        "burst": 2,
        "produces": "api_foothold",
        "details": {"http_method": "POST", "uri_path": "/api/v1/fetch"},
    },
    AssetType.WEB_APP: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "web_app_exploit",
        "action": "http_rce_request",
        "burst": 1,
        "produces": "web_foothold",
        "details": {"http_method": "POST", "uri_path": "/api/v1/render"},
    },
    AssetType.VPN: {
        "tactic": "Initial Access",
        "technique": "T1078",
        "event_type": "vpn_credential_login",
        "action": "vpn_auth_success",
        "burst": 4,
        "produces": "vpn_session",
        "details": {"user": "{user}", "auth_method": "password"},
    },
    AssetType.EMAIL_GATEWAY: {
        "tactic": "Initial Access",
        "technique": "T1566.001",
        "event_type": "spearphish_delivery",
        "action": "deliver_attachment",
        "burst": 1,
        "produces": "phish_delivered",
        "details": {"user": "{user}", "subject": "Urgent Invoice Review"},
    },
    AssetType.WORKSTATION: {
        "tactic": "Execution",
        "technique": "T1059.001",
        "event_type": "endpoint_script_exec",
        "action": "powershell_exec",
        "burst": 1,
        "os_filter": "windows",
        "produces": "endpoint_foothold",
        "details": {"parent_process": "outlook.exe", "command_line": "powershell -enc SQBFAFgA -w hidden"},
    },
    AssetType.EDR: {
        "tactic": "Defense Evasion",
        "technique": "T1562.001",
        "event_type": "edr_alert_telemetry",
        "action": "suspicious_process_activity",
        "burst": 1,
        "produces": "endpoint_foothold",
        "details": {"user": "{user}"},
    },
    AssetType.KUBERNETES: {
        "tactic": "Execution",
        "technique": "T1609",
        "event_type": "k8s_pod_exec",
        "action": "create:pods/exec",
        "burst": 1,
        "produces": "pod_foothold",
        "details": {"namespace": "{namespace}", "command_line": "cat /var/run/secrets/kubernetes.io/serviceaccount/token"},
    },
    AssetType.MICROSERVICE: {
        "tactic": "Execution",
        "technique": "T1059.004",
        "event_type": "service_shell_exec",
        "action": "exec_command",
        "burst": 1,
        "os_filter": "linux",
        "produces": "service_foothold",
        "details": {"command_line": "/bin/sh -c id"},
    },
    AssetType.SERVERLESS: {
        "tactic": "Execution",
        "technique": "T1648",
        "event_type": "lambda_invoke_abuse",
        "action": "InvokeFunction",
        "burst": 1,
        "produces": "lambda_creds",
        "details": {"service": "{service}"},
    },
    AssetType.BASTION: {
        "tactic": "Lateral Movement",
        "technique": "T1021.004",
        "event_type": "bastion_ssh_pivot",
        "action": "ssh_login",
        "burst": 2,
        "produces": "lateral_session",
        "details": {"user": "{user}", "auth_method": "publickey"},
    },
    AssetType.VM_SERVER: {
        "tactic": "Lateral Movement",
        "technique": "T1021.004",
        "event_type": "internal_server_pivot",
        "action": "ssh_login",
        "burst": 1,
        "produces": "server_foothold",
        "details": {"user": "{user}"},
    },
    AssetType.IDP_SSO: {
        "tactic": "Credential Access",
        "technique": "T1078.004",
        "event_type": "sso_token_theft",
        "action": "sso_login",
        "burst": 3,
        "produces": "stolen_jwt",
        "details": {"user": "{user}", "stolen_token": "{stolen_token}"},
    },
    AssetType.ACTIVE_DIRECTORY: {
        "tactic": "Credential Access",
        "technique": "T1558.003",
        "event_type": "kerberoast_tgs_request",
        "action": "kerberos_tgs_req",
        "burst": 3,
        "produces": "ad_tgs_ticket",
        "details": {"user": "{user}", "service": "{service}"},
    },
    AssetType.IAM: {
        "tactic": "Privilege Escalation",
        "technique": "T1098.001",
        "event_type": "iam_assume_role_abuse",
        "action": "sts:AssumeRole",
        "burst": 1,
        "produces": "temp_aws_creds",
        "details": {"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}"},
    },
    AssetType.SECRETS_MANAGER: {
        "tactic": "Credential Access",
        "technique": "T1555",
        "event_type": "secret_value_harvest",
        "action": "GetSecretValue",
        "burst": 2,
        "produces": "vault_secret",
        "details": {"service": "{service}", "access_key_id": "{temp_access_key}"},
    },
    AssetType.GIT_REPO: {
        "tactic": "Collection",
        "technique": "T1213.003",
        "event_type": "repo_secret_clone",
        "action": "git_clone",
        "burst": 1,
        "produces": "repo_token",
        "details": {"user": "{user}", "service": "{service}"},
    },
    AssetType.CICD: {
        "tactic": "Persistence",
        "technique": "T1195.002",
        "event_type": "cicd_pipeline_tamper",
        "action": "modify_workflow",
        "burst": 1,
        "produces": "poisoned_pipeline",
        "details": {"user": "{user}", "workflow": ".github/workflows/deploy.yml"},
    },
    AssetType.CONTAINER_REGISTRY: {
        "tactic": "Execution",
        "technique": "T1525",
        "event_type": "registry_image_push",
        "action": "ecr:PutImage",
        "burst": 1,
        "produces": "poisoned_image",
        "details": {"access_key_id": "{temp_access_key}", "image_tag": "prod-latest"},
    },
    AssetType.DATABASE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "database_bulk_select",
        "action": "select",
        "burst": 1,
        "produces": "db_dump",
        "details": {"db_name": "{db_name}", "query": "SELECT * FROM sensitive_records LIMIT 50000;"},
    },
    AssetType.DATA_WAREHOUSE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "dwh_bulk_export",
        "action": "copy_unload",
        "burst": 1,
        "produces": "dwh_dump",
        "details": {"db_name": "{db_name}", "query": "COPY INTO @stage FROM analytics.customers;"},
    },
    AssetType.OBJECT_STORAGE: {
        "tactic": "Exfiltration",
        "technique": "T1530",
        "event_type": "object_storage_exfil",
        "action": "GetObject",
        "burst": 3,
        "produces": "exfil_archive",
        "details": {"bucket": "{bucket}", "object_key": "exports/customer_dump.tar.gz"},
    },
    AssetType.CACHE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "cache_session_dump",
        "action": "redis_scan_dump",
        "burst": 1,
        "produces": "cached_sessions",
        "details": {"query": "SCAN 0 MATCH session:* COUNT 1000"},
    },
}


def build_attack_path_scenario(
    hops: list[str],
    spec: ArchitectureSpec,
    *,
    execution_mode: str = "kill_chain",
    prompt: str = "",
) -> CustomAttackScenario:
    """Build a scenario strictly following the selected topology attack path hops with asset-specific TTPs."""
    from archsim.simulator.dsl import (
        CustomAttackScenario,
        CustomScenarioStep,
        _clean_prompt_one_line,
        _infer_missing_movement_fields,
        build_fallback_custom_scenario,
    )

    by_id = {c.id: c for c in spec.components}
    valid_hops = [h for h in hops if h in by_id]
    if not valid_hops:
        return build_fallback_custom_scenario(prompt or "Attack path simulation", spec)

    edge_map = {(e.source, e.target): e for e in spec.edges}
    steps: list[CustomScenarioStep] = []
    prev_fact: str | None = None
    for idx, cid in enumerate(valid_hops):
        comp = by_id[cid]
        src = _pick_step_log_source(comp)
        is_first = idx == 0
        is_last = idx == len(valid_hops) - 1
        prev_edge = edge_map.get((valid_hops[idx - 1], cid)) if idx > 0 else None
        proto = prev_edge.protocol if prev_edge else "https"
        port = prev_edge.allowed_ports[0] if (prev_edge and prev_edge.allowed_ports) else 443
        vuln_tag = comp.vulnerabilities[0] if comp.vulnerabilities else None
        prof = _ASSET_HOP_PROFILES.get(comp.type, {})

        tactic = str(prof.get("tactic") or ("Initial Access" if is_first else ("Exfiltration" if is_last else "Lateral Movement")))
        tech = str(prof.get("technique") or ("T1190" if is_first else ("T1530" if is_last else "T1021")))
        ev_type = str(prof.get("event_type") or ("path_entry_probe" if is_first else ("crown_jewel_access" if is_last else "path_lateral_hop")))
        act = str(prof.get("action") or ("exploit_entry" if is_first else ("exfil_or_query" if is_last else "pivot_connect")))
        burst = int(prof.get("burst") or 1)
        os_filt: Literal["any", "windows", "macos", "linux"] = prof.get("os_filter", "any") if src.value.startswith("edr_") else "any"
        produces_name = str(prof.get("produces") or f"hop_{idx}_access")
        requires = [] if is_first else ([prev_fact] if prev_fact else [f"hop_{idx - 1}_access"])

        if prev_edge and prev_edge.edge_type == "identity_trust" and not is_last:
            if comp.type == AssetType.ACTIVE_DIRECTORY:
                tactic, tech, ev_type, act = "Credential Access", "T1558.003", "kerberoast_tgs_request", "kerberos_tgs_req"
                produces_name = "ad_tgs_ticket"
            else:
                tactic, tech, ev_type, act = "Privilege Escalation", "T1098.001", "trust_pivot_assume_role", "sts:AssumeRole"
                produces_name = "temp_aws_creds"

        if is_first:
            sev = Severity.MEDIUM if burst > 1 else Severity.HIGH
            produces = [produces_name]
        elif is_last:
            if tactic not in ("Collection", "Exfiltration", "Impact"):
                tactic = "Exfiltration" if comp.type == AssetType.OBJECT_STORAGE else "Collection"
            sev = Severity.CRITICAL
            produces = ["target_impact"]
        else:
            sev = Severity.CRITICAL if (prev_edge and prev_edge.edge_type == "identity_trust") else Severity.HIGH
            produces = [produces_name]

        details: dict[str, Any] = {
            "session_id": "{session_id}",
            "src_ip": "{client_ip}",
            "protocol": proto,
            "dst_port": port,
            "path_hop": f"{idx + 1}/{len(valid_hops)}",
        }
        prof_details = prof.get("details")
        if isinstance(prof_details, dict):
            for dk, dv in prof_details.items():
                if dk not in details:
                    details[dk] = dv
        if prev_edge and prev_edge.edge_type == "identity_trust":
            details.setdefault("access_key_id", "{temp_access_key}")
            details.setdefault("role_arn", "{assumed_role_arn}")
        if vuln_tag:
            details["cve"] = vuln_tag
            details["exploited_vuln"] = vuln_tag

        if prev_edge and prev_edge.edge_type == "identity_trust":
            vector_desc = f"Identity Trust ({proto}/{port}) → {act}"
        elif vuln_tag:
            vector_desc = f"{vuln_tag} via {proto}/{port}"
        elif is_first:
            vector_desc = f"Entry exploit ({proto}/{port}) → {ev_type}"
        else:
            vector_desc = f"{proto}/{port} pivot ({act})"
        mtype_val: Literal[
            "initial_access",
            "vertical_escalation",
            "horizontal_lateral",
            "objective_impact",
            "defense_evasion",
        ] = (
            "initial_access"
            if is_first
            else ("objective_impact" if is_last else ("vertical_escalation" if (prev_edge and prev_edge.edge_type == "identity_trust") or tactic in ("Privilege Escalation", "Credential Access") else "horizontal_lateral"))
        )
        steps.append(
            CustomScenarioStep(
                target_component=cid,
                source_component=valid_hops[idx - 1] if idx > 0 else "external",
                movement_type=mtype_val,
                movement_vector=vector_desc[:180],
                log_source=src,
                mitre_tactic=tactic,
                mitre_technique=tech,
                event_type=ev_type,
                action=act,
                outcome="alert",
                severity=sev,
                delay_seconds=0 if is_first else 30,
                burst_count=burst,
                burst_interval_seconds=2,
                os_filter=os_filt,
                requires_facts=requires,
                produces_facts=produces,
                details=details,
            )
        )
        prev_fact = produces[0]

    if execution_mode == "atomic":
        chosen = steps[-1].model_copy(update={"delay_seconds": 0, "requires_facts": []})
        steps = [chosen]

    first_comp = by_id[valid_hops[0]]
    actor_cat = (
        ActorCategory.EXTERNAL_ATTACKER
        if first_comp.exposure == "public" or first_comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET)
        else ActorCategory.COMPROMISED_SERVICE
    )
    enriched_steps = _infer_missing_movement_fields(steps, spec, actor_category=actor_cat)
    slug = re.sub(r"[^a-z0-9]+", "_", f"path_{valid_hops[0]}_{valid_hops[-1]}").strip("_")[:40]
    mode_tag = "atomic" if execution_mode == "atomic" else "chain"
    cleaned_desc = _clean_prompt_one_line(prompt)
    return CustomAttackScenario(
        id=f"{slug}_{mode_tag}",
        name=f"Attack Path ({' → '.join(valid_hops)})" + (" [Atomic]" if execution_mode == "atomic" else ""),
        description=(cleaned_desc or f"Targeted {execution_mode} scenario along discovered path {' -> '.join(valid_hops)}."),
        actor_category=actor_cat,
        steps=enriched_steps,
    )


