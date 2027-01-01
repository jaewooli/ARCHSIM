"""Real Sigma YAML rule evaluator, optional ``pySigma`` validator, and Docker ``wazuh-logtest`` runner.

Evaluates user-supplied or ArchSim-generated Sigma YAML rules directly against exported wire
records (with zero reads of internal ``SecurityEvent.labels``, ``severity``, or ``outcome``).
Uses a safe recursive-descent boolean parser for Sigma ``condition`` expressions (no ``eval``).
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from archsim.exporters.ids_native import (
    to_linux_auditd_line,
    to_linux_pam_line,
    to_linux_sudo_line,
    to_suricata_eve_record,
)
from archsim.exporters.native import (
    to_cicd_audit_record,
    to_cloudtrail_record,
    to_db_audit_record,
    to_email_security_record,
    to_k8s_audit_record,
    to_okta_record,
)
from archsim.exporters.siem_native import (
    to_firewall_line,
    to_nginx_line,
    to_wazuh_syslog_line,
    to_windows_event_record,
)
from archsim.models import LogSourceType, SecurityEvent


def load_sigma_rules_from_yaml(raw_yaml: str) -> list[dict[str, Any]]:
    """Parse one or more Sigma YAML documents from a string."""
    rules: list[dict[str, Any]] = []
    for doc in yaml.safe_load_all(raw_yaml):
        if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
            rules.append(doc)
    return rules


def load_sigma_rules_from_path(path: Path) -> list[dict[str, Any]]:
    """Load Sigma YAML rules from a single file or recursively from a directory."""
    if not path.exists():
        raise FileNotFoundError(f"Sigma rules path not found: {path}")
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml"))
    rules: list[dict[str, Any]] = []
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8")
            rules.extend(load_sigma_rules_from_yaml(text))
        except (OSError, yaml.YAMLError):
            continue
    return rules


def validate_sigma_rules_with_pysigma(raw_docs: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Optionally validate Sigma YAML rule dicts with ``pySigma`` if installed."""
    try:
        from sigma.rule import SigmaRule  # type: ignore[import-not-found]
    except ImportError:
        return False, []

    errors: list[str] = []
    for idx, doc in enumerate(raw_docs, start=1):
        try:
            SigmaRule.from_dict(doc)
        except Exception as exc:
            title = str(doc.get("title") or f"rule-{idx}")
            errors.append(f"{title}: {exc}")
    return True, errors


def _flatten_dict(obj: dict[str, Any], prefix: str = "", out: dict[str, Any] | None = None) -> dict[str, Any]:
    res = out if out is not None else {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            _flatten_dict(v, key, res)
        else:
            res[key] = v
    return res


def event_to_sigma_flat_record(event: SecurityEvent, *, strip_labels: bool = True) -> tuple[dict[str, Any], str]:
    """Convert a SecurityEvent to a flattened Sigma field map + raw text strictly via native exporters."""
    flat: dict[str, Any] = {
        "log_source": event.log_source.value,
        "dst_component": event.dst_component,
        "src_ip": event.src_ip,
    }
    raw_parts: list[str] = []

    if event.log_source == LogSourceType.EDR_PROCESS or event.vendor == "microsoft_ad":
        win = to_windows_event_record(event, strip_labels=strip_labels)
        win_sys = win.get("win", {}).get("system", {})
        win_ed = win.get("win", {}).get("eventdata", {})
        _flatten_dict(win, out=flat)
        if "eventID" in win_sys:
            flat["EventID"] = str(win_sys["eventID"])
        if "channel" in win_sys:
            flat["Channel"] = str(win_sys["channel"])
        for ek, ev_val in win_ed.items():
            flat[ek] = ev_val
        raw_parts.append(json.dumps(win, ensure_ascii=False))
        audit_line = to_linux_auditd_line(event, strip_labels=strip_labels)
        sudo_line = to_linux_sudo_line(event, strip_labels=strip_labels)
        if audit_line:
            raw_parts.append(audit_line)
        if sudo_line:
            raw_parts.append(sudo_line)
    elif event.log_source == LogSourceType.K8S_AUDIT:
        k8s = to_k8s_audit_record(event, strip_labels=strip_labels)
        _flatten_dict(k8s, out=flat)
        raw_parts.append(json.dumps(k8s, ensure_ascii=False))
    elif event.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT, LogSourceType.STORAGE_ACCESS):
        ct = to_cloudtrail_record(event, strip_labels=strip_labels)
        _flatten_dict(ct, out=flat)
        if event.log_source == LogSourceType.IAM_AUDIT:
            win = to_windows_event_record(event, strip_labels=strip_labels)
            win_sys = win.get("win", {}).get("system", {})
            win_ed = win.get("win", {}).get("eventdata", {})
            if "eventID" in win_sys:
                flat["EventID"] = str(win_sys["eventID"])
            for ek, ev_val in win_ed.items():
                flat.setdefault(ek, ev_val)
            raw_parts.append(json.dumps(win, ensure_ascii=False))
        raw_parts.append(json.dumps(ct, ensure_ascii=False))
    elif event.log_source == LogSourceType.IDP_AUTH:
        okta = to_okta_record(event, strip_labels=strip_labels)
        _flatten_dict(okta, out=flat)
        win = to_windows_event_record(event, strip_labels=strip_labels)
        win_sys = win.get("win", {}).get("system", {})
        if "eventID" in win_sys:
            flat["EventID"] = str(win_sys["eventID"])
        raw_parts.append(json.dumps(okta, ensure_ascii=False))
    elif event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        nginx = to_nginx_line(event, strip_labels=strip_labels)
        raw_parts.append(nginx)
        m_req = re.search(r'"([A-Z]+)\s+(\S+)\s+HTTP/[\d.]+"\s+(\d{3})', nginx)
        if m_req:
            flat["cs-method"] = m_req.group(1)
            flat["c-uri"] = m_req.group(2)
            flat["cs-uri-query"] = m_req.group(2).split("?", 1)[1] if "?" in m_req.group(2) else ""
            flat["sc-status"] = int(m_req.group(3))
        eve = to_suricata_eve_record(event, strip_labels=strip_labels)
        _flatten_dict(eve, out=flat)
        raw_parts.append(json.dumps(eve, ensure_ascii=False))
    elif event.log_source == LogSourceType.SSH_AUTH:
        ssh_line = to_wazuh_syslog_line(event, strip_labels=strip_labels)
        pam_line = to_linux_pam_line(event, strip_labels=strip_labels)
        sudo_line = to_linux_sudo_line(event, strip_labels=strip_labels)
        if ssh_line:
            raw_parts.append(ssh_line)
        if pam_line:
            raw_parts.append(pam_line)
        if sudo_line:
            raw_parts.append(sudo_line)
        if event.details.get("command"):
            flat["CommandLine"] = str(event.details["command"])
    elif event.log_source == LogSourceType.FIREWALL:
        fw_line = to_firewall_line(event, strip_labels=strip_labels)
        if fw_line:
            raw_parts.append(fw_line)
        eve = to_suricata_eve_record(event, strip_labels=strip_labels)
        _flatten_dict(eve, out=flat)
        raw_parts.append(json.dumps(eve, ensure_ascii=False))
    elif event.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS, LogSourceType.EDR_NETWORK):
        eve = to_suricata_eve_record(event, strip_labels=strip_labels)
        _flatten_dict(eve, out=flat)
        if event.details.get("query_type"):
            flat["query_type"] = str(event.details["query_type"])
        raw_parts.append(json.dumps(eve, ensure_ascii=False))
    elif event.log_source == LogSourceType.DB_AUDIT:
        db = to_db_audit_record(event, strip_labels=strip_labels)
        _flatten_dict(db, out=flat)
        raw_parts.append(json.dumps(db, ensure_ascii=False))
    elif event.log_source == LogSourceType.CICD_AUDIT:
        cicd = to_cicd_audit_record(event, strip_labels=strip_labels)
        _flatten_dict(cicd, out=flat)
        raw_parts.append(json.dumps(cicd, ensure_ascii=False))
    elif event.log_source == LogSourceType.EMAIL_SECURITY:
        em = to_email_security_record(event, strip_labels=strip_labels)
        _flatten_dict(em, out=flat)
        raw_parts.append(json.dumps(em, ensure_ascii=False))
    else:
        win = to_windows_event_record(event, strip_labels=strip_labels)
        _flatten_dict(win, out=flat)
        raw_parts.append(json.dumps(win, ensure_ascii=False))

    return flat, " ".join(raw_parts)


_WINDASH_RE = re.compile(r"[\-/–—―]")


def _base64_variants(text: str, *, offsets: bool = False) -> list[str]:
    variants: list[str] = []
    for enc in ("utf-8", "utf-16-le"):
        raw = text.encode(enc)
        if not offsets:
            variants.append(base64.b64encode(raw).decode("ascii"))
            continue
        for pad in (0, 1, 2):
            b64 = base64.b64encode((b" " * pad) + raw).decode("ascii")
            start = (pad * 4 + 2) // 3
            trimmed = b64[start:].rstrip("=")
            if trimmed:
                variants.append(trimmed[:-1] if len(trimmed) > 2 else trimmed)
    return variants


def _match_single_value(actual: Any, pattern: Any, modifiers: list[str]) -> bool:
    if pattern is None:
        return actual is None
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(_match_single_value(item, pattern, modifiers) for item in actual)

    act_s = str(actual)
    pat_s = str(pattern)

    if "cidr" in modifiers:
        try:
            ip_obj = ipaddress.ip_address(act_s.strip())
            net_obj = ipaddress.ip_network(pat_s.strip(), strict=False)
            return ip_obj in net_obj
        except ValueError:
            return False

    if "base64offset" in modifiers or "base64" in modifiers:
        use_offsets = "base64offset" in modifiers
        return any(v in act_s for v in _base64_variants(pat_s, offsets=use_offsets))

    if "windash" in modifiers:
        act_s = _WINDASH_RE.sub("-", act_s)
        pat_s = _WINDASH_RE.sub("-", pat_s)

    act_low = act_s.lower()
    pat_low = pat_s.lower()

    if "re" in modifiers:
        try:
            return re.search(pat_s, act_s) is not None
        except re.error:
            return False
    if "contains" in modifiers:
        return pat_low in act_low
    if "startswith" in modifiers:
        return act_low.startswith(pat_low)
    if "endswith" in modifiers:
        return act_low.endswith(pat_low)
    if "*" in pat_s or "?" in pat_s:
        return fnmatch.fnmatchcase(act_low, pat_low)
    return act_low == pat_low


def _eval_field_condition(field_spec: str, expected: Any, flat_record: dict[str, Any], raw_text: str) -> bool:
    parts = field_spec.split("|")
    field_name = parts[0].strip()
    modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]
    match_all = "all" in modifiers

    if field_name.lower() == "keywords":
        patterns = expected if isinstance(expected, list) else [expected]
        if match_all:
            return all(_match_single_value(raw_text, p, ["contains"]) for p in patterns)
        return any(_match_single_value(raw_text, p, ["contains"]) for p in patterns)

    # Exact key or case-insensitive lookup
    actual: Any = flat_record.get(field_name)
    if actual is None and field_name not in flat_record:
        fl_low = field_name.lower()
        for k, v in flat_record.items():
            if k.lower() == fl_low:
                actual = v
                break

    patterns = expected if isinstance(expected, list) else [expected]
    if match_all:
        return all(_match_single_value(actual, p, modifiers) for p in patterns)
    return any(_match_single_value(actual, p, modifiers) for p in patterns)


def _eval_selection_block(block: Any, flat_record: dict[str, Any], raw_text: str) -> bool:
    if isinstance(block, dict):
        return all(_eval_field_condition(k, v, flat_record, raw_text) for k, v in block.items())
    if isinstance(block, list):
        return any(
            _eval_selection_block(item, flat_record, raw_text)
            if isinstance(item, dict)
            else _match_single_value(raw_text, item, ["contains"])
            for item in block
        )
    return False


_COND_TOKEN_RE = re.compile(
    r"\(|\)|\b(?:and|or|not)\b|\b(?:1|all)\s+of\s+[A-Za-z0-9_*.-]+|[A-Za-z0-9_.-]+",
    re.IGNORECASE,
)


def _eval_condition_expr(expr: str, block_results: dict[str, bool]) -> bool:
    tokens = _COND_TOKEN_RE.findall(expr)
    if not tokens:
        return False
    pos = 0

    def _parse_or() -> bool:
        nonlocal pos
        val = _parse_and()
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            rhs = _parse_and()
            val = val or rhs
        return val

    def _parse_and() -> bool:
        nonlocal pos
        val = _parse_not()
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            rhs = _parse_not()
            val = val and rhs
        return val

    def _parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == "not":
            pos += 1
            return not _parse_not()
        return _parse_atom()

    def _parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            val = _parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        low = tok.lower()
        m_of = re.match(r"^(1|all)\s+of\s+([A-Za-z0-9_*.-]+)$", low)
        if m_of:
            quant, pat = m_of.group(1), m_of.group(2)
            if pat == "them":
                matched_vals = list(block_results.values())
            else:
                matched_vals = [v for k, v in block_results.items() if fnmatch.fnmatchcase(k.lower(), pat)]
            if not matched_vals:
                return False
            return all(matched_vals) if quant == "all" else any(matched_vals)
        return block_results.get(tok, False)

    return _parse_or()


def match_sigma_rule(rule: dict[str, Any], flat_record: dict[str, Any], raw_text: str) -> bool:
    """Evaluate a single Sigma YAML rule dict against a flattened exported record."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return False
    condition = str(detection.get("condition") or "").strip()
    if not condition:
        return False
    block_results: dict[str, bool] = {}
    for key, val in detection.items():
        if key == "condition" or key == "timeframe":
            continue
        block_results[key] = _eval_selection_block(val, flat_record, raw_text)
    return _eval_condition_expr(condition, block_results)


def _logsource_matches(logsource: dict[str, Any], event: SecurityEvent, flat: dict[str, Any]) -> bool:
    if not logsource:
        return True
    prod = str(logsource.get("product") or "").strip().lower()
    cat = str(logsource.get("category") or "").strip().lower()
    svc = str(logsource.get("service") or "").strip().lower()

    if prod == "kubernetes" or svc == "kubernetes":
        return event.log_source == LogSourceType.K8S_AUDIT
    if prod == "aws":
        if svc == "s3":
            return event.log_source == LogSourceType.STORAGE_ACCESS
        return event.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT, LogSourceType.STORAGE_ACCESS)
    if svc == "okta":
        return event.log_source == LogSourceType.IDP_AUTH
    if prod == "github" or svc == "github":
        return event.log_source == LogSourceType.CICD_AUDIT
    if svc == "sshd":
        return event.log_source == LogSourceType.SSH_AUTH
    if cat == "process_creation":
        return event.log_source == LogSourceType.EDR_PROCESS
    if cat == "network_connection":
        return event.log_source in (LogSourceType.EDR_NETWORK, LogSourceType.FIREWALL)
    if cat == "file_event":
        return event.log_source == LogSourceType.EDR_FILE
    if cat == "dns":
        return event.log_source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY)
    if cat == "webserver":
        return event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
    if cat == "firewall":
        return event.log_source in (LogSourceType.WAF, LogSourceType.FIREWALL, LogSourceType.VPN_AUTH)
    if cat == "database":
        return event.log_source == LogSourceType.DB_AUDIT
    if cat == "antivirus":
        return event.log_source == LogSourceType.EMAIL_SECURITY
    if prod == "windows":
        return "EventID" in flat or event.log_source in (
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_NETWORK,
            LogSourceType.EDR_FILE,
            LogSourceType.EDR_DNS,
            LogSourceType.IDP_AUTH,
            LogSourceType.IAM_AUDIT,
        )
    return True


def evaluate_sigma_rules_against_events(
    rules: list[dict[str, Any]],
    events: list[SecurityEvent],
    *,
    strip_labels: bool = True,
) -> dict[str, Any]:
    """Evaluate a list of Sigma YAML rule dicts against exported telemetry events."""
    pysigma_ok, pysigma_errors = validate_sigma_rules_with_pysigma(rules)
    rule_ids: list[str] = []
    titles: list[str] = []
    tp: list[int] = [0] * len(rules)
    fp: list[int] = [0] * len(rules)
    app: list[int] = [0] * len(rules)

    for idx, r in enumerate(rules):
        rule_ids.append(str(r.get("id") or f"sigma_{idx + 1}"))
        titles.append(str(r.get("title") or rule_ids[-1]))

    mal_total = 0
    ben_total = 0
    mal_detected = 0
    ben_fp = 0

    for ev in events:
        is_mal = bool(ev.labels.get("is_malicious"))
        if is_mal:
            mal_total += 1
        else:
            ben_total += 1

        flat, raw_text = event_to_sigma_flat_record(ev, strip_labels=strip_labels)
        hit_any = False
        for idx, r in enumerate(rules):
            ls_raw = r.get("logsource")
            ls: dict[str, Any] = ls_raw if isinstance(ls_raw, dict) else {}
            if not _logsource_matches(ls, ev, flat):
                continue
            app[idx] += 1
            if match_sigma_rule(r, flat, raw_text):
                hit_any = True
                if is_mal:
                    tp[idx] += 1
                else:
                    fp[idx] += 1

        if hit_any:
            if is_mal:
                mal_detected += 1
            else:
                ben_fp += 1

    per_rule = [
        {
            "rule_id": rule_ids[i],
            "source_framework": "sigma_yaml",
            "title": titles[i],
            "tp": tp[i],
            "fp": fp[i],
            "applicable_events": app[i],
            "matched": (tp[i] + fp[i]) > 0,
        }
        for i in range(len(rules))
    ]
    evaluated = len(per_rule)
    triggered = sum(1 for r in per_rule if r["matched"])

    return {
        "mode": "sigma_yaml",
        "pysigma_available": pysigma_ok,
        "pysigma_validation_errors": pysigma_errors,
        "malicious_events": mal_total,
        "benign_events": ben_total,
        "rules_evaluated": evaluated,
        "rules_triggered": triggered,
        "rule_coverage_pct": round((triggered / max(1, evaluated)) * 100.0, 1),
        "malicious_detected_events": mal_detected,
        "malicious_detection_rate_pct": round((mal_detected / max(1, mal_total)) * 100.0, 1),
        "benign_false_positives": ben_fp,
        "benign_fpr_pct": round((ben_fp / max(1, ben_total)) * 100.0, 2),
        "per_rule": per_rule,
    }


def run_wazuh_logtest_docker(
    lines: list[str],
    *,
    container: str = "single-node-wazuh.manager-1",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Optionally run raw log lines through a live Wazuh Manager container's ``wazuh-logtest -q``."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {
            "ok": False,
            "available": False,
            "container": container,
            "tested_lines": 0,
            "matched_lines": 0,
            "results": [],
            "error": "docker binary not found in PATH",
        }
    if not lines:
        return {
            "ok": True,
            "available": True,
            "container": container,
            "tested_lines": 0,
            "matched_lines": 0,
            "results": [],
            "error": None,
        }
    try:
        proc = subprocess.run(
            [docker_bin, "exec", "-i", container, "/var/ossec/bin/wazuh-logtest", "-q"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ok": False,
            "available": True,
            "container": container,
            "tested_lines": len(lines),
            "matched_lines": 0,
            "results": [],
            "error": str(exc),
        }

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    results: list[dict[str, Any]] = []
    cur: dict[str, Any] = {}
    for raw_ln in output.splitlines():
        ln = raw_ln.strip()
        if ln.startswith("**Phase 1:"):
            if cur:
                results.append(cur)
            cur = {"decoder": None, "rule_id": None, "rule_level": None, "description": None}
        elif ln.startswith("name:") and cur and cur.get("decoder") is None:
            cur["decoder"] = ln.split(":", 1)[1].strip().strip("'")
        elif ln.startswith("id:") and cur and cur.get("rule_id") is None:
            cur["rule_id"] = ln.split(":", 1)[1].strip().strip("'")
        elif ln.startswith("level:") and cur and cur.get("rule_level") is None:
            val = ln.split(":", 1)[1].strip()
            cur["rule_level"] = int(val) if val.isdigit() else 0
        elif ln.startswith("description:") and cur and cur.get("description") is None:
            cur["description"] = ln.split(":", 1)[1].strip().strip("'")
    if cur:
        results.append(cur)

    matched = sum(1 for r in results if r.get("rule_id"))
    return {
        "ok": proc.returncode == 0,
        "available": True,
        "container": container,
        "tested_lines": len(lines),
        "matched_lines": matched,
        "results": results,
        "error": None if proc.returncode == 0 else output.strip()[:400],
    }
