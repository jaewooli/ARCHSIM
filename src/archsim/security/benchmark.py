"""Offline Python emulation of external detection rulesets (Wazuh built-in + SigmaHQ-equivalent).

Measures how accurately ArchSim's exported wire telemetry (formatted through native exporters
with ground-truth labels stripped) triggers 12 emulated external detection rules WITHOUT
relying on ArchSim's own custom rules (``100500``–``100518``) or reading internal
``SecurityEvent.labels``, ``SecurityEvent.severity``, or ``SecurityEvent.outcome`` fields.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from archsim.exporters.ids_native import (
    to_linux_auditd_line,
    to_linux_sudo_line,
    to_suricata_eve_record,
)
from archsim.exporters.native import to_cloudtrail_record, to_k8s_audit_record, to_okta_record
from archsim.exporters.siem_native import to_nginx_line, to_windows_event_record
from archsim.models import (
    ArchitectureSpec,
    LogSourceType,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    VolumeProfile,
)
from archsim.siem.wazuh_agent import format_event_for_wazuh_agent
from archsim.siem.wazuh_modules import build_fim_event_from_security_event
from archsim.simulator import stream_telemetry

_SSHD_FAIL_RE = re.compile(r"sshd\[\d+\]:\s+Failed\s+\S+\s+for\s+\S+\s+from\s+\S+", re.IGNORECASE)
_NGINX_SQLI_TRAV_RE = re.compile(
    r"(?:union\s*(?:\+|%20|\s)+select|(?:'|\b)(?:or|and)\s+'?1'?\s*=\s*'?1\b|\.\./|%2e%2e%2f|\$\{jndi:|/etc/passwd|sql_injection|path_traversal|<script)",
    re.IGNORECASE,
)
_SYSMON_SUSP_CMD_RE = re.compile(
    r"(?:-enc(?:odedcommand)?\b|frombase64string|vssadmin\b.*delete|wbadmin\b|bcdedit\b|certutil\b.*urlcache|mimikatz|invoke-expression|\biex\b|mshta\b|wscript\b)",
    re.IGNORECASE,
)
_LINUX_SUSP_AUDIT_RE = re.compile(
    r"(?:systemctl\s+stop|falcon-sensor|/etc/shadow|chmod\s+\+?s|nc\s+-e|curl\b.*\|\s*(?:ba)?sh|sudo\s+-l|python3?\s+-c|cat\s+/var/run/secrets)",
    re.IGNORECASE,
)
_CT_HIGH_RISK_EVENTS = frozenset(
    {
        "putrolepolicy",
        "attachrolepolicy",
        "createaccesskey",
        "stoplogging",
        "deletetrail",
        "disablekey",
        "schedulekeydeletion",
        "assumerole",
        "assumerolewithwebidentity",
        "assumerolewithsaml",
        "getcalleridentity",
        "getsecretvalue",
    }
)
_CT_TAMPER_EVENTS = frozenset(
    {
        "putrolepolicy",
        "attachrolepolicy",
        "createaccesskey",
        "stoplogging",
        "deletetrail",
        "disablekey",
        "schedulekeydeletion",
    }
)


@dataclass(frozen=True)
class _RuleStat:
    rule_id: str
    source_framework: Literal["wazuh_builtin", "sigmahq"]
    title: str
    tp: int = 0
    fp: int = 0
    applicable_events: int = 0


def _is_malicious(ev: SecurityEvent) -> bool:
    return bool(ev.labels.get("is_malicious"))


def _eval_rule_set(events: list[SecurityEvent], *, strip_labels: bool) -> tuple[list[_RuleStat], int, int, int, int]:
    defs: list[tuple[str, Literal["wazuh_builtin", "sigmahq"], str]] = [
        ("wazuh_builtin_5710_sshd_fail", "wazuh_builtin", "Wazuh 5710 — SSHD authentication failed"),
        ("wazuh_builtin_31103_web_sqli_traversal", "wazuh_builtin", "Wazuh 31103 — Web SQLi / Traversal / JNDI"),
        ("wazuh_builtin_60122_win_4625", "wazuh_builtin", "Wazuh 60122 — Windows logon failure (Event 4625)"),
        ("wazuh_builtin_92032_sysmon_powershell", "wazuh_builtin", "Wazuh 92032 — Sysmon Event 1 suspicious shell"),
        ("wazuh_builtin_80790_linux_audit_sudo", "wazuh_builtin", "Wazuh 80790 — Linux auditd/sudo suspicious exec"),
        ("wazuh_builtin_86601_suricata_alert", "wazuh_builtin", "Wazuh 86601 — Suricata EVE alert signature"),
        ("wazuh_builtin_80250_aws_cloudtrail", "wazuh_builtin", "Wazuh 80250 — AWS CloudTrail high-risk API"),
        ("wazuh_builtin_550_fim_syscheck", "wazuh_builtin", "Wazuh 550 — Native FIM (8:syscheck:) event"),
        ("sigmahq_win_suspicious_powershell", "sigmahq", "SigmaHQ — Suspicious PowerShell / vssadmin"),
        ("sigmahq_aws_iam_or_kms_tamper", "sigmahq", "SigmaHQ — AWS IAM / KMS / CloudTrail tamper"),
        ("sigmahq_k8s_pods_exec_or_secrets", "sigmahq", "SigmaHQ — K8s pods/exec or secrets access"),
        ("sigmahq_okta_anomalous_auth", "sigmahq", "SigmaHQ — Okta MFA fatigue / impossible travel"),
    ]
    tp = {d[0]: 0 for d in defs}
    fp = {d[0]: 0 for d in defs}
    app = {d[0]: 0 for d in defs}

    mal_total = 0
    ben_total = 0
    mal_detected = 0
    ben_fp = 0

    for ev in events:
        is_mal = _is_malicious(ev)
        if is_mal:
            mal_total += 1
        else:
            ben_total += 1

        hit_any = False

        def _record(rid: str, matched: bool, *, mal: bool = is_mal) -> None:
            nonlocal hit_any
            app[rid] += 1
            if matched:
                hit_any = True
                if mal:
                    tp[rid] += 1
                else:
                    fp[rid] += 1

        # 1. SSHD failure (Wazuh 5710)
        if ev.log_source == LogSourceType.SSH_AUTH:
            wire_ssh = format_event_for_wazuh_agent(ev, strip_labels=strip_labels).decode("utf-8", errors="replace")
            _record("wazuh_builtin_5710_sshd_fail", bool(_SSHD_FAIL_RE.search(wire_ssh)))

        # 2. Web SQLi / Traversal / JNDI (Wazuh 31103)
        if ev.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
            nginx_line = to_nginx_line(ev, strip_labels=strip_labels)
            _record("wazuh_builtin_31103_web_sqli_traversal", bool(_NGINX_SQLI_TRAV_RE.search(nginx_line)))

        # 3 & 4 & 9. Windows Security 4625 & Sysmon 1 (Wazuh 60122 / 92032 + SigmaHQ)
        if ev.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH, LogSourceType.EDR_PROCESS):
            win_rec = to_windows_event_record(ev, strip_labels=strip_labels)
            win_sys = win_rec.get("win", {}).get("system", {})
            win_data = win_rec.get("win", {}).get("eventdata", {})
            eid = str(win_sys.get("eventID") or "")
            if ev.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH):
                _record("wazuh_builtin_60122_win_4625", eid == "4625")
            if ev.log_source == LogSourceType.EDR_PROCESS:
                cmd = str(win_data.get("CommandLine") or "")
                img = str(win_data.get("Image") or "").lower()
                is_susp_cmd = bool(_SYSMON_SUSP_CMD_RE.search(cmd))
                _record("wazuh_builtin_92032_sysmon_powershell", eid == "1" and is_susp_cmd)
                is_susp_bin = img.endswith(("powershell.exe", "pwsh.exe", "vssadmin.exe", "cmd.exe", "certutil.exe"))
                _record("sigmahq_win_suspicious_powershell", eid == "1" and is_susp_bin and is_susp_cmd)

        # 5. Linux auditd / sudo (Wazuh 80790)
        if ev.log_source == LogSourceType.EDR_PROCESS:
            audit_line = to_linux_auditd_line(ev, strip_labels=strip_labels)
            sudo_line = to_linux_sudo_line(ev, strip_labels=strip_labels)
            combined = f"{audit_line} {sudo_line}"
            _record(
                "wazuh_builtin_80790_linux_audit_sudo",
                ("type=EXECVE" in audit_line or "sudo:" in sudo_line) and bool(_LINUX_SUSP_AUDIT_RE.search(combined)),
            )

        # 6. Suricata EVE alert (Wazuh 86601)
        if ev.log_source in (
            LogSourceType.WAF,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.FIREWALL,
            LogSourceType.DNS_QUERY,
            LogSourceType.EDR_DNS,
            LogSourceType.EDR_NETWORK,
            LogSourceType.SSH_AUTH,
        ):
            eve = to_suricata_eve_record(ev, strip_labels=strip_labels)
            alert_raw = eve.get("alert")
            alert_obj: dict[str, Any] = alert_raw if isinstance(alert_raw, dict) else {}
            _record(
                "wazuh_builtin_86601_suricata_alert",
                eve.get("event_type") == "alert" and bool(alert_obj.get("signature")),
            )

        # 7 & 10. AWS CloudTrail (Wazuh 80250 + SigmaHQ IAM/KMS tamper)
        # Evaluated strictly from exported CloudTrail JSON (no internal severity/outcome reads).
        if ev.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT, LogSourceType.STORAGE_ACCESS):
            ct = to_cloudtrail_record(ev, strip_labels=strip_labels)
            ev_name = str(ct.get("eventName") or "").strip().lower()
            ev_src = str(ct.get("eventSource") or "").strip().lower()
            is_high_risk_ct = ev_name in _CT_HIGH_RISK_EVENTS or ct.get("errorCode") == "AccessDenied"
            _record("wazuh_builtin_80250_aws_cloudtrail", bool(ev_src) and is_high_risk_ct)
            _record(
                "sigmahq_aws_iam_or_kms_tamper",
                any(s in ev_src for s in ("iam.", "kms.", "cloudtrail.")) and ev_name in _CT_TAMPER_EVENTS,
            )

        # 8. Native Wazuh FIM 8:syscheck: (Wazuh 550)
        if ev.log_source == LogSourceType.EDR_FILE:
            fim_raw = build_fim_event_from_security_event(ev, strip_labels=strip_labels)
            matched_fim = False
            if fim_raw is not None and fim_raw.startswith(b"8:syscheck:"):
                fim_obj = json.loads(fim_raw[len(b"8:syscheck:") :].decode("utf-8"))
                attrs = fim_obj.get("data", {}).get("attributes", {})
                matched_fim = fim_obj.get("type") == "event" and bool(attrs.get("hash_sha256"))
            _record("wazuh_builtin_550_fim_syscheck", matched_fim)

        # 11. SigmaHQ Kubernetes pods/exec or secrets access (strictly from audit.k8s.io/v1 JSON)
        if ev.log_source == LogSourceType.K8S_AUDIT:
            k8s = to_k8s_audit_record(ev, strip_labels=strip_labels)
            obj_ref_raw = k8s.get("objectRef")
            obj_ref: dict[str, Any] = obj_ref_raw if isinstance(obj_ref_raw, dict) else {}
            req_uri = str(k8s.get("requestURI") or "").lower()
            verb = str(k8s.get("verb") or "").lower()
            k8s_blob = json.dumps(k8s.get("annotations") or {}, ensure_ascii=False).lower()
            matched_k8s = (
                str(obj_ref.get("subresource") or "").lower() == "exec"
                or "/exec" in req_uri
                or (str(obj_ref.get("resource") or "").lower() == "secrets" and verb in ("get", "list", "watch"))
                or any(tok in k8s_blob for tok in ("hostpath", "privileged", "nsenter"))
            )
            _record("sigmahq_k8s_pods_exec_or_secrets", matched_k8s)

        # 12. SigmaHQ Okta anomalous auth
        if ev.log_source == LogSourceType.IDP_AUTH:
            okta = to_okta_record(ev, strip_labels=strip_labels)
            ev_t = str(okta.get("eventType") or "").lower()
            outcome_res = str(okta.get("outcome", {}).get("result") or "").upper()
            okta_blob = json.dumps(okta, ensure_ascii=False).lower()
            matched_okta = ev_t.startswith(("user.session.", "user.mfa.", "user.authentication.")) and (
                outcome_res in ("FAILURE", "DENY")
                or any(k in okta_blob for k in ("impossible_travel", "push_fatigue", "rogue_mfa", "mfa_bypass"))
            )
            _record("sigmahq_okta_anomalous_auth", matched_okta)

        if hit_any:
            if is_mal:
                mal_detected += 1
            else:
                ben_fp += 1

    stats = [
        _RuleStat(rule_id=rid, source_framework=fw, title=title, tp=tp[rid], fp=fp[rid], applicable_events=app[rid])
        for rid, fw, title in defs
    ]
    return stats, mal_total, ben_total, mal_detected, ben_fp


def run_external_rules_benchmark(
    spec: ArchitectureSpec,
    *,
    seed: int = 42,
    scale_preset: ScalePreset = ScalePreset.SMALL,
    strip_labels: bool = True,
    sigma_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run mixed telemetry through either real Sigma YAML rules or 12 emulated external rules."""
    cfg = ScaleConfig(
        preset=scale_preset,
        threat_ratio=0.12,
        events_per_actor=10.0,
        volume_profile=VolumeProfile.REALISTIC,
        seed=seed,
        start_time=datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc),
    )
    t0 = time.perf_counter()
    events: list[SecurityEvent] = []
    with stream_telemetry(spec, cfg, use_llm=False, sort_events=False) as stream:
        for ev in stream:
            events.append(ev)
    sim_ms = (time.perf_counter() - t0) * 1000.0
    total = len(events)
    throughput_eps = round((total / max(0.001, sim_ms / 1000.0)), 1)

    if sigma_rules:
        from archsim.security.sigma_eval import evaluate_sigma_rules_against_events

        sigma_res = evaluate_sigma_rules_against_events(sigma_rules, events, strip_labels=strip_labels)
        return {
            "architecture_name": spec.name,
            "scale_preset": scale_preset.value,
            "seed": seed,
            "strip_labels": strip_labels,
            "total_events": total,
            "duration_ms": round(sim_ms, 1),
            "throughput_eps": throughput_eps,
            **sigma_res,
        }

    stats, mal_total, ben_total, mal_detected, ben_fp = _eval_rule_set(events, strip_labels=strip_labels)
    per_rule = [
        {
            "rule_id": s.rule_id,
            "source_framework": s.source_framework,
            "title": s.title,
            "tp": s.tp,
            "fp": s.fp,
            "applicable_events": s.applicable_events,
            "matched": (s.tp + s.fp) > 0,
        }
        for s in stats
    ]
    rules_evaluated = len(per_rule)
    rules_triggered = sum(1 for r in per_rule if r["matched"])

    return {
        "mode": "emulated_12",
        "architecture_name": spec.name,
        "scale_preset": scale_preset.value,
        "seed": seed,
        "strip_labels": strip_labels,
        "total_events": total,
        "malicious_events": mal_total,
        "benign_events": ben_total,
        "duration_ms": round(sim_ms, 1),
        "throughput_eps": throughput_eps,
        "rules_evaluated": rules_evaluated,
        "rules_triggered": rules_triggered,
        "rule_coverage_pct": round((rules_triggered / max(1, rules_evaluated)) * 100.0, 1),
        "malicious_detected_events": mal_detected,
        "malicious_detection_rate_pct": round((mal_detected / max(1, mal_total)) * 100.0, 1),
        "benign_false_positives": ben_fp,
        "benign_fpr_pct": round((ben_fp / max(1, ben_total)) * 100.0, 2),
        "per_rule": per_rule,
    }


def format_benchmark_markdown(report: dict[str, Any]) -> str:
    """Render an external ruleset compatibility benchmark report as Markdown."""
    mode = str(report.get("mode") or "emulated_12")
    subtitle = (
        f"> Evaluated **{report['rules_evaluated']} real Sigma YAML rules** strictly on exported wire records "
        "(no `labels`, `severity`, or `outcome` reads)."
        if mode == "sigma_yaml"
        else "> Offline Python emulation of 12 external rules (Wazuh built-in + SigmaHQ-equivalent) "
        "evaluated strictly on exported wire records (no `labels`, `severity`, or `outcome` reads)."
    )
    lines = [
        f"## External Ruleset Compatibility Benchmark — `{report['architecture_name']}`",
        "",
        subtitle,
        "",
        f"- **Scale / Seed**: `{report['scale_preset']}` / `{report['seed']}` (`strip_labels={report['strip_labels']}`)",
        f"- **Events**: `{report['total_events']}` total (`{report['malicious_events']}` malicious, `{report['benign_events']}` benign)",
        f"- **Generation Throughput**: **`{report['throughput_eps']:,} EPS`** (`{report['duration_ms']} ms`)",
        f"- **External Rule Coverage**: **`{report['rules_triggered']}/{report['rules_evaluated']}`** (`{report['rule_coverage_pct']}%`)",
        f"- **Malicious Detection Rate**: **`{report['malicious_detection_rate_pct']}%`** (`{report['malicious_detected_events']}/{report['malicious_events']}`)",
        f"- **Benign False-Positive Rate**: **`{report['benign_fpr_pct']}%`** (`{report['benign_false_positives']}/{report['benign_events']}`)",
        "",
        "| Rule ID | Framework | Title | TP | FP | Applicable | Status |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for r in report["per_rule"]:
        status = "HIT" if r["matched"] else "NO-HIT"
        lines.append(
            f"| `{r['rule_id']}` | `{r['source_framework']}` | {r['title']} | "
            f"{r['tp']} | {r['fp']} | {r['applicable_events']} | `{status}` |"
        )
    return "\n".join(lines)
