"""Deterministic MockActor persona factory with EDR endpoints, identities, and behavioral profiles."""

from __future__ import annotations

import hashlib
import random
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal

from faker import Faker

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

from archsim.catalog import ATTACK_SCENARIOS
from archsim.llm_content import DomainContext
from archsim.models import (
    ActorCategory,
    ActorCohortPrediction,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    EndpointProfile,
    MockActor,
    NetworkZone,
)
from archsim.parsers.base import ZONE_SUBNET_PREFIX

USER_AGENTS_HUMAN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36",
)
USER_AGENTS_BOT = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "python-requests/2.32.3",
    "curl/8.7.1",
    "Go-http-client/2.0",
)
USER_AGENTS_ATTACKER = (
    "sqlmap/1.8.5#stable (https://sqlmap.org)",
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
    "python-httpx/0.27.0",
)

EXTERNAL_COUNTRIES = ("KR", "US", "JP", "SG", "DE", "GB", "CA", "AU")
THREAT_COUNTRIES = ("RU", "KP", "IR", "CN", "NL", "RO", "UA", "BR")


def _random_ip(rng: random.Random, prefix: str) -> str:
    parts = prefix.split(".")
    while len(parts) < 4:
        parts.append(str(rng.randint(2, 250)))
    return ".".join(parts[:4])


def _unique_ip(rng: random.Random, prefix: str, used_ips: set[str]) -> str:
    """Allocate a deterministic collision-free IP within the given /16 or /24 prefix."""
    for _ in range(32):
        cand = _random_ip(rng, prefix)
        if cand not in used_ips:
            used_ips.add(cand)
            return cand
    base_parts = prefix.split(".")
    if len(base_parts) <= 2:
        p0, p1 = base_parts[0], base_parts[1] if len(base_parts) == 2 else "10"
        for a in range(2, 251):
            for b in range(2, 251):
                cand = f"{p0}.{p1}.{a}.{b}"
                if cand not in used_ips:
                    used_ips.add(cand)
                    return cand
    else:
        net = ".".join(base_parts[:3])
        for host in range(2, 254):
            cand = f"{net}.{host}"
            if cand not in used_ips:
                used_ips.add(cand)
                return cand
    return _random_ip(rng, prefix)


def _user_agent_for_os(os_type: Literal["windows", "macos", "linux"]) -> str:
    if os_type == "windows":
        return USER_AGENTS_HUMAN[0]
    if os_type == "macos":
        return USER_AGENTS_HUMAN[1]
    return USER_AGENTS_HUMAN[2]


def _unique_external_ip(rng: random.Random, first_octet: int, used_ips: set[str]) -> str:
    for _ in range(64):
        second = rng.randint(10, 220)
        if first_octet == 198 and second in (18, 19, 51):
            second = rng.choice([20, 45, 72, 134, 210])
        cand = f"{first_octet}.{second}.{rng.randint(2, 250)}.{rng.randint(2, 250)}"
        if cand not in used_ips:
            used_ips.add(cand)
            return cand
    return _unique_ip(rng, f"{first_octet}.20", used_ips)


def _alloc_unique_handle(
    base: str,
    used_handles: set[str],
    domain: str,
    used_emails: set[str],
    *,
    username_prefix: str = "",
    email_prefix: str = "",
) -> tuple[str, str]:
    suffix = 0
    while True:
        cand_base = base if suffix == 0 else f"{base}{suffix}"
        uname = f"{username_prefix}{cand_base}"
        email = f"{email_prefix}{cand_base}@{domain}"
        if uname not in used_handles and email not in used_emails:
            used_handles.add(uname)
            used_emails.add(email)
            return uname, email
        suffix += 1


def _os_aware_mitre_techniques(
    scenario_id: str | None,
    base_techniques: list[str],
    os_type: Literal["windows", "macos", "linux"],
) -> list[str]:
    if os_type == "windows" or not scenario_id:
        return list(base_techniques)
    if scenario_id == "phishing_edr_c2":
        exec_tech = "T1059.002" if os_type == "macos" else "T1059.004"
        cred_tech = "T1555.001" if os_type == "macos" else "T1003.008"
        out = [
            exec_tech if t == "T1059.001" else (cred_tech if t == "T1003.001" else t)
            for t in base_techniques
        ]
        return out
    if scenario_id == "ransomware_encryption_chain":
        exec_tech = "T1059.002" if os_type == "macos" else "T1059.004"
        return [exec_tech if t == "T1059.001" else t for t in base_techniques]
    return list(base_techniques)


def _detect_edr_vendor(spec: ArchitectureSpec) -> str:
    for comp in spec.components:
        if comp.type == AssetType.EDR:
            return comp.vendor
    return "crowdstrike_falcon"


def _department_vlan_octet(dept: str, category: ActorCategory) -> int:
    """Map an actor's role/department to a deterministic /24 VLAN third octet."""
    if category == ActorCategory.PRIVILEGED_ADMIN:
        return 10
    low = (dept or "").strip().lower()
    if any(k in low for k in ("sre", "cloud", "secops", "보안")):
        return 10
    if category == ActorCategory.INTERNAL_DEVELOPER or any(
        k in low for k in ("eng", "dev", "platform", "backend", "frontend", "data", "개발")
    ):
        return 20
    if any(k in low for k in ("fin", "재무", "회계", "account")):
        return 30
    if any(k in low for k in ("ope", "ops", "운영", "총무")):
        return 40
    if any(k in low for k in ("sal", "영업", "세일즈", "biz", "business")):
        return 50
    if any(k in low for k in ("mkt", "market", "마케팅")):
        return 60
    if any(k in low for k in ("hr", "human", "인사", "people")):
        return 70
    if any(k in low for k in ("it", "infra", "support", "help", "sec", "adm", "인프라", "관리")):
        return 80
    digest = hashlib.sha256((low or "general").encode("utf-8")).digest()
    return 90 + (digest[0] % 100)


def _unique_ip_in_vlan(
    rng: random.Random,
    prefix: str,
    base_third: int,
    used_ips: set[str] | None,
) -> str:
    """Allocate a collision-free IPv4 host inside ``{prefix}.{base_third}.0/24`` (overflowing cleanly)."""
    third = max(1, min(250, base_third))
    start_host = rng.randint(10, 245)
    for third_off in range(16):
        cur_third = ((third - 1 + third_off) % 250) + 1
        for h_off in range(240):
            host = ((start_host - 10 + h_off) % 240) + 10
            cand = f"{prefix}.{cur_third}.{host}"
            if used_ips is None or cand not in used_ips:
                if used_ips is not None:
                    used_ips.add(cand)
                return cand
    return _unique_ip(rng, prefix, used_ips) if used_ips is not None else _random_ip(rng, prefix)


def _make_endpoint(
    rng: random.Random,
    prefix: str,
    idx: int,
    edr_vendor: str,
    os_choices: tuple[tuple[Literal["windows", "macos", "linux"], str], ...],
    ip_prefix: str = "10.20",
    *,
    vlan_octet: int | None = None,
    used_hostnames: set[str] | None = None,
    used_ips: set[str] | None = None,
    used_macs: set[str] | None = None,
    faker: Faker | None = None,
) -> EndpointProfile:
    os_type, os_ver = rng.choice(os_choices)
    host_tag = "WKSTN" if os_type == "windows" else ("MBP" if os_type == "macos" else "LNX")
    seq = idx
    hostname = f"{host_tag}-{prefix}-{seq:03d}"
    while used_hostnames is not None and hostname in used_hostnames:
        seq += 1
        hostname = f"{host_tag}-{prefix}-{seq:03d}"
    if used_hostnames is not None:
        used_hostnames.add(hostname)

    if vlan_octet is not None:
        local_ip = _unique_ip_in_vlan(rng, ip_prefix, vlan_octet, used_ips)
    else:
        local_ip = _unique_ip(rng, ip_prefix, used_ips) if used_ips is not None else _random_ip(rng, ip_prefix)
    fk = faker or Faker()
    mac = fk.mac_address()
    while used_macs is not None and mac in used_macs:
        mac = fk.mac_address()
    if used_macs is not None:
        used_macs.add(mac)

    agent_hash = hashlib.sha256(f"{hostname}:{edr_vendor}:{seq}".encode()).hexdigest()[:16]
    return EndpointProfile(
        hostname=hostname,
        os_type=os_type,
        os_version=os_ver,
        edr_vendor=edr_vendor,
        edr_agent_id=f"aid-{agent_hash}",
        local_ip=local_ip,
        mac_address=mac,
    )


def _scenario_for_category(category: ActorCategory) -> str | None:
    for sc in ATTACK_SCENARIOS.values():
        if sc.actor_category == category:
            return sc.id
    return None


def materialize_actors(
    spec: ArchitectureSpec,
    cohorts: list[ActorCohortPrediction],
    seed: int = 42,
    domain_context: DomainContext | None = None,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> list[MockActor]:
    rng = random.Random(seed)
    fake = Faker()
    fake.seed_instance(seed)
    edr_vendor = _detect_edr_vendor(spec)
    actors: list[MockActor] = []
    ctx = domain_context or DomainContext()
    domain = ctx.corporate_domain
    cust_domain = ctx.customer_email_domain
    corp_departments = tuple(ctx.corp_departments)
    eng_departments = tuple(ctx.eng_departments)
    admin_departments = tuple(ctx.admin_departments)
    service_names = tuple(ctx.service_names)
    insider_departments = (corp_departments[0], eng_departments[0], admin_departments[-1])
    used_hostnames: set[str] = set()
    used_ips: set[str] = {c.ip_address for c in spec.components if c.ip_address}
    used_macs: set[str] = set()
    used_usernames: set[str] = set()
    used_emails: set[str] = set()

    for cohort in cohorts:
        cat = cohort.category
        targets = cohort.triggering_components or [c.id for c in spec.components[:3]] or ["core_infra"]
        cohort_scenarios = list(cohort.assigned_scenarios)
        if not cohort_scenarios and cohort.is_threat:
            default_sc = _scenario_for_category(cat)
            if default_sc:
                cohort_scenarios = [default_sc]

        for i in range(1, cohort.count + 1):
            scenario_id = cohort_scenarios[(i - 1) % len(cohort_scenarios)] if cohort_scenarios else None
            if scenario_id and custom_scenarios and scenario_id in custom_scenarios:
                actor_mitre = list(custom_scenarios[scenario_id].to_attack_scenario_spec().mitre_techniques)
            elif scenario_id and scenario_id in ATTACK_SCENARIOS:
                actor_mitre = list(ATTACK_SCENARIOS[scenario_id].mitre_techniques)
            else:
                actor_mitre = list(cohort.mitre_techniques)
            actor_id = f"{cat.value}_{i:04d}"
            first = fake.first_name()
            last = fake.last_name()
            full_name = f"{first} {last}"
            safe_first = re.sub(r"[^a-z0-9]", "", first.lower()) or "u"
            safe_last = re.sub(r"[^a-z0-9]", "", last.lower()) or "user"
            short_user = f"{safe_first[0]}.{safe_last}{i if i > 1 else ''}"

            if cat == ActorCategory.EXTERNAL_CUSTOMER:
                cust_uname, cust_email = _alloc_unique_handle(
                    short_user, used_usernames, cust_domain, used_emails, username_prefix="cust_"
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=cust_uname,
                        display_name=full_name,
                        email=cust_email,
                        role="Customer",
                        source_ip=_unique_external_ip(rng, rng.choice([52, 104, 121, 175, 211]), used_ips),
                        geo_country=rng.choice(EXTERNAL_COUNTRIES),
                        user_agent=fake.user_agent(),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["web_browse", "api_call", "login", "checkout"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.EXTERNAL_ANONYMOUS:
                is_bot = rng.random() < 0.45
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"anon_{'bot' if is_bot else 'visitor'}_{i:04d}",
                        display_name=f"Anonymous {'Crawler' if is_bot else 'Visitor'} #{i}",
                        role="Crawler" if is_bot else "Unauthenticated Visitor",
                        source_ip=_unique_external_ip(rng, rng.choice([34, 66, 157, 198]), used_ips),
                        geo_country=rng.choice(EXTERNAL_COUNTRIES),
                        user_agent=rng.choice(USER_AGENTS_BOT) if is_bot else fake.user_agent(),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="low" if not is_bot else "high",
                            privilege_level="anonymous",
                            typical_actions=["http_get", "dns_lookup", "robots_fetch"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.INTERNAL_EMPLOYEE:
                dept = rng.choice(corp_departments)
                emp_uname, emp_email = _alloc_unique_handle(short_user, used_usernames, domain, used_emails)
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    i,
                    edr_vendor,
                    (("windows", "Windows 11 23H2"), ("macos", "macOS 14.6")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                    vlan_octet=_department_vlan_octet(dept, cat),
                    used_hostnames=used_hostnames,
                    used_ips=used_ips,
                    used_macs=used_macs,
                    faker=fake,
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=emp_uname,
                        display_name=full_name,
                        email=emp_email,
                        department=dept,
                        role=f"{dept} Specialist",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=_user_agent_for_os(ep.os_type),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 10),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["sso_login", "edr_office_process", "edr_browser_dns", "email_receive", "vpn_connect"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.INTERNAL_DEVELOPER:
                dept = rng.choice(eng_departments)
                dev_uname, dev_email = _alloc_unique_handle(
                    short_user, used_usernames, domain, used_emails, username_prefix="dev_", email_prefix="dev."
                )
                ep = _make_endpoint(
                    rng,
                    "DEV",
                    i,
                    edr_vendor,
                    (("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS"), ("windows", "Windows 11 23H2")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                    vlan_octet=_department_vlan_octet(dept, cat),
                    used_hostnames=used_hostnames,
                    used_ips=used_ips,
                    used_macs=used_macs,
                    faker=fake,
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=dev_uname,
                        display_name=full_name,
                        email=dev_email,
                        department=dept,
                        role="Software Engineer",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=_user_agent_for_os(ep.os_type),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(1, 13),
                            activity_level="high",
                            privilege_level="elevated",
                            typical_actions=["edr_dev_cli", "git_push", "k8s_get_pods", "ssh_bastion", "sso_login"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.PRIVILEGED_ADMIN:
                dept = rng.choice(admin_departments)
                adm_uname, adm_email = _alloc_unique_handle(
                    short_user, used_usernames, domain, used_emails, username_prefix="adm_", email_prefix="adm."
                )
                ep = _make_endpoint(
                    rng,
                    "ADM",
                    i,
                    edr_vendor,
                    (("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT],
                    vlan_octet=_department_vlan_octet(dept, cat),
                    used_hostnames=used_hostnames,
                    used_ips=used_ips,
                    used_macs=used_macs,
                    faker=fake,
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=adm_uname,
                        display_name=f"{full_name} (Admin)",
                        email=adm_email,
                        department=dept,
                        role=f"Principal {dept} Admin",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=_user_agent_for_os(ep.os_type),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 14),
                            activity_level="medium",
                            privilege_level="admin",
                            typical_actions=["iam_assume_role", "ssh_sudo", "k8s_admin", "db_maintenance", "cloud_config"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.SERVICE_ACCOUNT:
                svc = service_names[(i - 1) % len(service_names)]
                suffix = f"-{i}" if i > len(service_names) else ""
                svc_user = f"svc-{svc}{suffix}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=svc_user,
                        display_name=f"Service Account ({svc_user})",
                        department="Workloads",
                        role="Workload Machine Identity",
                        source_ip=_unique_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP], used_ips),
                        geo_country="KR",
                        user_agent="archsim-service-mesh/1.4",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="high",
                            privilege_level="system",
                            typical_actions=["db_query", "storage_rw", "k8s_api_watch", "internal_rpc"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.CICD_AUTOMATION:
                runner = f"ci-runner-{i:02d}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=runner,
                        display_name=f"CI/CD Pipeline Runner #{i}",
                        department="DevOps",
                        role="Deployment Automation",
                        source_ip=_unique_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT], used_ips),
                        geo_country="US",
                        user_agent="GitHub-Actions-Runner/2.317.0",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="elevated",
                            typical_actions=["pipeline_run", "image_push", "k8s_deploy", "secret_read"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.SECURITY_AGENT:
                agent_kind = ("edr-sensor-health", "vuln-scanner", "cspm-auditor", "siem-collector")[(i - 1) % 4]
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"sec-{agent_kind}-{i:02d}",
                        display_name=f"Security Telemetry Agent ({agent_kind})",
                        department="SecOps",
                        role="Security Sensor / Scanner",
                        source_ip=_unique_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT], used_ips),
                        geo_country="KR",
                        user_agent="SecOps-Scanner/4.2",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="system",
                            typical_actions=["cspm_describe", "edr_heartbeat", "vuln_probe", "audit_poll"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.THIRD_PARTY_PARTNER:
                partner = f"partner-b2b-{i:03d}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=partner,
                        display_name=f"B2B API Partner #{i}",
                        role="External API Integrator",
                        source_ip=_unique_external_ip(rng, rng.choice([18, 35, 54, 13]), used_ips),
                        geo_country=rng.choice(("US", "SG", "KR", "JP")),
                        user_agent="PartnerSyncSDK/3.1",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["partner_api_sync", "webhook_deliver", "s3_exchange"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.EXTERNAL_ATTACKER:
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username="anonymous",
                        display_name=f"External Threat Actor #{i}",
                        role="External Attacker",
                        source_ip=_unique_external_ip(rng, rng.choice([45, 91, 185, 194]), used_ips),
                        geo_country=rng.choice(THREAT_COUNTRIES),
                        user_agent=rng.choice(USER_AGENTS_ATTACKER),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="anonymous",
                            typical_actions=["recon_scan", "credential_stuffing", "sqli_probe", "path_traversal"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

            elif cat == ActorCategory.COMPROMISED_ENDPOINT:
                dept = rng.choice(corp_departments)
                ep_uname, ep_email = _alloc_unique_handle(short_user, used_usernames, domain, used_emails)
                os_labels: dict[str, tuple[Literal["windows", "macos", "linux"], str]] = {
                    "windows": ("windows", "Windows 11 23H2"),
                    "macos": ("macos", "macOS 14.6"),
                    "linux": ("linux", "Ubuntu 24.04 LTS"),
                }
                custom_os: set[str] = set()
                if scenario_id and custom_scenarios and scenario_id in custom_scenarios:
                    custom_os = {
                        st.os_filter
                        for st in custom_scenarios[scenario_id].steps
                        if st.os_filter != "any"
                    }
                if custom_os:
                    ep_os_choices: tuple[tuple[Literal["windows", "macos", "linux"], str], ...] = tuple(
                        os_labels[o] for o in sorted(custom_os) if o in os_labels
                    )
                elif i == 1:
                    ep_os_choices = (os_labels["windows"],)
                else:
                    ep_os_choices = (os_labels["windows"], os_labels["macos"], os_labels["linux"])
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    100 + i,
                    edr_vendor,
                    ep_os_choices,
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                    vlan_octet=_department_vlan_octet(dept, cat),
                    used_hostnames=used_hostnames,
                    used_ips=used_ips,
                    used_macs=used_macs,
                    faker=fake,
                )
                ep_mitre = (
                    actor_mitre
                    if (scenario_id and custom_scenarios and scenario_id in custom_scenarios)
                    else _os_aware_mitre_techniques(scenario_id, actor_mitre, ep.os_type)
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=ep_uname,
                        display_name=f"{full_name} (Compromised Endpoint)",
                        email=ep_email,
                        department=dept,
                        role="Compromised Employee Workstation",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=_user_agent_for_os(ep.os_type),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="standard",
                            typical_actions=["phishing_open", "powershell_encoded", "ad_discovery", "lsass_access", "c2_beacon"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=ep_mitre,
                    )
                )

            elif cat == ActorCategory.INSIDER_THREAT:
                dept = rng.choice(insider_departments)
                ins_uname, ins_email = _alloc_unique_handle(short_user, used_usernames, domain, used_emails)
                ins_os_labels: dict[str, tuple[Literal["windows", "macos", "linux"], str]] = {
                    "windows": ("windows", "Windows 11 23H2"),
                    "macos": ("macos", "macOS 14.6"),
                    "linux": ("linux", "Ubuntu 24.04 LTS"),
                }
                ins_custom_os: set[str] = set()
                if scenario_id and custom_scenarios and scenario_id in custom_scenarios:
                    ins_custom_os = {
                        st.os_filter
                        for st in custom_scenarios[scenario_id].steps
                        if st.os_filter != "any"
                    }
                ins_os_choices: tuple[tuple[Literal["windows", "macos", "linux"], str], ...] = (
                    tuple(ins_os_labels[o] for o in sorted(ins_custom_os) if o in ins_os_labels)
                    if ins_custom_os
                    else (ins_os_labels["macos"], ins_os_labels["windows"])
                )
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    200 + i,
                    edr_vendor,
                    ins_os_choices,
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                    vlan_octet=_department_vlan_octet(dept, cat),
                    used_hostnames=used_hostnames,
                    used_ips=used_ips,
                    used_macs=used_macs,
                    faker=fake,
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=ins_uname,
                        display_name=f"{full_name} (Insider Risk)",
                        email=ins_email,
                        department=dept,
                        role="Privileged Insider",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=_user_agent_for_os(ep.os_type),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 10),
                            activity_level="burst",
                            privilege_level="elevated",
                            typical_actions=["off_hours_login", "iam_escalate", "bulk_db_dump", "s3_mass_download"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

            elif cat == ActorCategory.COMPROMISED_SERVICE:
                svc = service_names[(i - 1) % len(service_names)]
                suffix = f"-{i}" if i > len(service_names) else ""
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"svc-{svc}{suffix}",
                        display_name=f"Hijacked Workload Identity ({svc})",
                        department="Workloads",
                        role="Compromised Service Account",
                        source_ip=_unique_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP], used_ips),
                        geo_country="KR",
                        user_agent="kubectl/v1.30.1 (linux/amd64)",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="system",
                            typical_actions=["k8s_list_secrets", "vault_bulk_read", "pod_exec", "anomalous_cloud_api"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

    return actors
