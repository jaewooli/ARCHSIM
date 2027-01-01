"""Wazuh Indexer alert collector, injection scoring, and Before/After regression diff.

Closes the purple-team validation loop (similar to OpenAEV collectors + VECTR scorecards)
by querying ``wazuh-alerts-*`` from the Wazuh Indexer API (or offline JSON/JSONL fixtures)
and measuring real rule detection rate, matched rule IDs, and detection latency per attack
injection.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from archsim.siem.sinks import SinkError


def _parse_iso(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fetch_wazuh_indexer_alerts(
    host: str,
    *,
    indexer_port: int = 9200,
    indexer_username: str = "admin",
    indexer_password: str,
    since_iso: str | None = None,
    until_iso: str | None = None,
    min_level: int = 3,
    size: int = 500,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Query real alerts from Wazuh Indexer ``wazuh-alerts-*``."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    cleaned = _validate_manager_host(host)
    if not indexer_password:
        raise SinkError("Wazuh Indexer password is required to fetch alerts.")

    filters: list[dict[str, Any]] = [{"range": {"rule.level": {"gte": int(min_level)}}}]
    if since_iso or until_iso:
        ts_range: dict[str, str] = {}
        if since_iso:
            ts_range["gte"] = since_iso
        if until_iso:
            ts_range["lte"] = until_iso
        filters.append(
            {
                "bool": {
                    "should": [
                        {"range": {"@timestamp": ts_range}},
                        {"range": {"timestamp": ts_range}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )

    query_body: dict[str, Any] = {
        "size": max(1, min(5000, int(size))),
        "sort": [
            {"@timestamp": {"order": "asc", "unmapped_type": "date"}},
            {"timestamp": {"order": "asc", "unmapped_type": "date"}},
        ],
        "query": {"bool": {"filter": filters}},
    }

    base_url = f"https://{cleaned}:{indexer_port}"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout, auth=(indexer_username, indexer_password)) as client:
            resp = client.post(f"{base_url}/wazuh-alerts-*/_search", json=query_body)
            if resp.status_code == 404:
                return []
            if resp.status_code >= 400:
                raise SinkError(f"Wazuh Indexer alert query failed (HTTP {resp.status_code}): {resp.text[:200]}")
            payload = resp.json()
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Indexer alert query failed ({base_url}): {exc}") from exc

    hits = payload.get("hits", {}).get("hits", []) if isinstance(payload, dict) else []
    if not isinstance(hits, list):
        return []
    return [h["_source"] for h in hits if isinstance(h, dict) and isinstance(h.get("_source"), dict)]


def _extract_alert_fields(alert: dict[str, Any]) -> dict[str, Any]:
    rule_raw = alert.get("rule")
    rule: dict[str, Any] = rule_raw if isinstance(rule_raw, dict) else {}
    mitre_raw = rule.get("mitre")
    mitre_obj: dict[str, Any] = mitre_raw if isinstance(mitre_raw, dict) else {}
    raw_ids = mitre_obj.get("id")
    mitre_ids: set[str] = set()
    if isinstance(raw_ids, list):
        mitre_ids = {str(x).strip().upper() for x in raw_ids if str(x).strip()}
    elif isinstance(raw_ids, str) and raw_ids.strip():
        mitre_ids = {raw_ids.strip().upper()}

    agent_raw = alert.get("agent")
    agent: dict[str, Any] = agent_raw if isinstance(agent_raw, dict) else {}
    data_raw = alert.get("data")
    data: dict[str, Any] = data_raw if isinstance(data_raw, dict) else {}
    aws_raw = data.get("aws")
    aws_obj: dict[str, Any] = aws_raw if isinstance(aws_raw, dict) else {}
    win_raw = data.get("win")
    win_obj: dict[str, Any] = win_raw if isinstance(win_raw, dict) else {}
    win_ed_raw = win_obj.get("eventdata")
    win_ed: dict[str, Any] = win_ed_raw if isinstance(win_ed_raw, dict) else {}

    ips: set[str] = set()
    for cand in (
        data.get("srcip"),
        data.get("src_ip"),
        aws_obj.get("sourceIPAddress"),
        win_ed.get("IpAddress"),
        alert.get("srcip"),
    ):
        if isinstance(cand, str) and cand.strip():
            ips.add(cand.strip())

    hosts: set[str] = set()
    for cand in (agent.get("name"), data.get("dst_component"), data.get("hostname")):
        if isinstance(cand, str) and cand.strip():
            hosts.add(cand.strip())

    aws_uid_raw = aws_obj.get("userIdentity")
    aws_uid: dict[str, Any] = aws_uid_raw if isinstance(aws_uid_raw, dict) else {}
    users: set[str] = set()
    for cand in (
        data.get("srcuser"),
        data.get("user"),
        win_ed.get("TargetUserName"),
        aws_uid.get("userName"),
    ):
        if isinstance(cand, str) and cand.strip() and cand.strip().lower() != "anonymous":
            users.add(cand.strip())

    raw_groups = rule.get("groups")
    groups: set[str] = set()
    if isinstance(raw_groups, list):
        groups = {str(g).strip().lower() for g in raw_groups if str(g).strip()}

    ts = _parse_iso(alert.get("timestamp") or alert.get("@timestamp"))
    raw_level = rule.get("level")
    level = int(raw_level) if isinstance(raw_level, (int, float)) and not isinstance(raw_level, bool) else 0
    return {
        "timestamp": ts,
        "rule_id": str(rule.get("id") or "").strip(),
        "level": level,
        "description": str(rule.get("description") or "").strip(),
        "mitre_ids": mitre_ids,
        "ips": ips,
        "hosts": hosts,
        "users": users,
        "groups": groups,
        "full_log": str(alert.get("full_log") or ""),
    }


def _host_matches(alert_hosts: set[str], target_hosts: set[str], target_comps: set[str]) -> bool:
    for ah in alert_hosts:
        if ah in target_hosts or ah in target_comps:
            return True
        for comp in target_comps:
            if comp and ah.startswith(f"{comp}-"):
                return True
    return False


def format_wazuh_verification_markdown(report: dict[str, Any]) -> str:
    """Render a Wazuh real-alert verification scorecard as Markdown."""
    lat_str = (
        f"{report['mean_detection_latency_seconds']}s"
        if report.get("mean_detection_latency_seconds") is not None
        else "N/A"
    )
    lines = [
        "## Wazuh Indexer Detection Verification Report",
        "",
        f"- **Detected Injections**: **{report['detected_injections']}/{report['total_injections']}** (`{report['detection_rate_pct']}%`)",
        f"- **Missed Injections**: `{report['missed_injections']}`",
        f"- **Mean Detection Latency**: `{lat_str}`",
        f"- **Alerts Scanned / Matched**: `{report['total_alerts_scanned']}` / `{report['matched_alerts_total']}`",
        "",
        "| Injection ID | Scenario | Status | Alerts | Max Lvl | Latency | Matched Rules | Missed MITRE |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |",
    ]
    for item in report.get("per_injection", []):
        st = "DETECTED" if item["detected"] else "MISSED"
        lat = f"{item['detection_latency_seconds']}s" if item.get("detection_latency_seconds") is not None else "-"
        rules = ", ".join(item.get("matched_rule_ids") or []) or "-"
        missed = ", ".join(item.get("missed_mitre_techniques") or []) or "-"
        lines.append(
            f"| `{item['injection_id']}` | `{item['scenario_id']}` | `{st}` | "
            f"{item['matched_alert_count']} | {item['max_rule_level']} | {lat} | {rules} | {missed} |"
        )
    if report.get("rule_hits_summary"):
        lines.extend(["", "### Top Triggered Wazuh Rules", "", "| Rule ID | Level | Hits | Description |", "| :--- | :---: | :---: | :--- |"])
        for rh in report["rule_hits_summary"][:15]:
            lines.append(f"| `{rh['rule_id']}` | {rh['level']} | {rh['count']} | {rh['description']} |")
    return "\n".join(lines)


def score_injections_against_wazuh_alerts(
    injections: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    window_after_seconds: float = 180.0,
) -> dict[str, Any]:
    """Correlate real Wazuh alerts back to ArchSim attack injections and score detection coverage."""
    parsed_alerts = [_extract_alert_fields(a) for a in alerts if isinstance(a, dict)]
    rule_counts: Counter[str] = Counter()
    rule_meta: dict[str, tuple[int, str]] = {}
    matched_alert_indices: set[int] = set()
    per_injection: list[dict[str, Any]] = []
    latencies: list[float] = []

    for inj in injections:
        inj_id = str(inj.get("injection_id") or "")
        sc_id = str(inj.get("scenario_id") or "")
        inj_ts = _parse_iso(inj.get("injected_at"))
        tl_raw = inj.get("timeline")
        timeline: list[Any] = tl_raw if isinstance(tl_raw, list) else []
        last_ts = inj_ts
        for step in timeline:
            if isinstance(step, dict):
                st_ts = _parse_iso(step.get("timestamp"))
                if st_ts is not None and (last_ts is None or st_ts > last_ts):
                    last_ts = st_ts

        win_start = inj_ts - timedelta(seconds=10) if inj_ts is not None else None
        win_end = last_ts + timedelta(seconds=max(0.0, window_after_seconds)) if last_ts is not None else None

        attacker_ips = {str(x).strip() for x in (inj.get("attacker_ips") or []) if str(x).strip()}
        comp_users = {
            str(x).strip()
            for x in [*(inj.get("compromised_users") or []), *(inj.get("sanitized_users") or [])]
            if str(x).strip() and str(x).strip().lower() != "anonymous"
        }
        target_comps = {str(x).strip() for x in (inj.get("target_components") or []) if str(x).strip()}
        target_hosts = {str(x).strip() for x in (inj.get("target_hosts") or []) if str(x).strip()}
        mitre_techs = {str(x).strip().upper() for x in (inj.get("mitre_techniques") or []) if str(x).strip()}
        sc_low = sc_id.lower()

        matched_rules: set[str] = set()
        detected_mitre: set[str] = set()
        matched_count = 0
        max_level = 0
        first_alert_ts: datetime | None = None
        matched_step_comps: set[str] = set()

        for idx, al in enumerate(parsed_alerts):
            al_ts: datetime | None = al["timestamp"]
            if win_start is not None and al_ts is not None and al_ts < win_start:
                continue
            if win_end is not None and al_ts is not None and al_ts > win_end:
                continue

            full_log: str = al["full_log"]
            on_target = _host_matches(al["hosts"], target_hosts, target_comps)
            ip_match = bool(attacker_ips & al["ips"]) or any(ip in full_log for ip in attacker_ips)
            user_match = on_target and bool(comp_users & al["users"])
            mitre_overlap = mitre_techs & al["mitre_ids"]
            mitre_match = bool(mitre_overlap) and (on_target or al["level"] >= 7)
            scenario_tag_match = on_target and bool(sc_low) and (
                sc_low in al["groups"] or sc_low in al["description"].lower()
            )

            if not (ip_match or user_match or mitre_match or scenario_tag_match):
                continue

            matched_count += 1
            matched_alert_indices.add(idx)
            rid = al["rule_id"]
            if rid:
                matched_rules.add(rid)
                rule_counts[rid] += 1
                prev = rule_meta.get(rid)
                if prev is None or al["level"] > prev[0]:
                    rule_meta[rid] = (al["level"], al["description"])
            if al["level"] > max_level:
                max_level = al["level"]
            detected_mitre.update(mitre_overlap)
            if al_ts is not None and (first_alert_ts is None or al_ts < first_alert_ts):
                first_alert_ts = al_ts
            for h in al["hosts"]:
                if h in target_comps:
                    matched_step_comps.add(h)
                else:
                    for c in target_comps:
                        if c and h.startswith(f"{c}-"):
                            matched_step_comps.add(c)

        latency: float | None = None
        if inj_ts is not None and first_alert_ts is not None:
            latency = round(max(0.0, (first_alert_ts - inj_ts).total_seconds()), 2)
            latencies.append(latency)

        total_steps = int(inj.get("total_steps") or len(timeline) or 0)
        matched_steps = 0
        if timeline:
            for step in timeline:
                if not isinstance(step, dict):
                    continue
                s_tech = str(step.get("mitre_technique") or "").strip().upper()
                s_comp = str(step.get("dst_component") or "").strip()
                if (s_tech and s_tech in detected_mitre) or (s_comp and s_comp in matched_step_comps):
                    matched_steps += 1
        elif matched_count > 0:
            matched_steps = min(total_steps, max(1, len(detected_mitre) or 1))

        missed_mitre = sorted(mitre_techs - detected_mitre)
        per_injection.append(
            {
                "injection_id": inj_id,
                "scenario_id": sc_id,
                "detected": matched_count > 0,
                "matched_alert_count": matched_count,
                "matched_rule_ids": sorted(matched_rules),
                "max_rule_level": max_level,
                "detection_latency_seconds": latency,
                "detected_mitre_techniques": sorted(detected_mitre),
                "missed_mitre_techniques": missed_mitre,
                "matched_steps": matched_steps,
                "total_steps": total_steps,
            }
        )

    total_inj = len(per_injection)
    detected_inj = sum(1 for r in per_injection if r["detected"])
    rule_hits_summary = [
        {
            "rule_id": rid,
            "level": rule_meta[rid][0],
            "description": rule_meta[rid][1],
            "count": cnt,
        }
        for rid, cnt in rule_counts.most_common()
    ]
    report: dict[str, Any] = {
        "total_injections": total_inj,
        "detected_injections": detected_inj,
        "missed_injections": total_inj - detected_inj,
        "detection_rate_pct": round((detected_inj / max(1, total_inj)) * 100.0, 1) if total_inj > 0 else 0.0,
        "mean_detection_latency_seconds": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "total_alerts_scanned": len(parsed_alerts),
        "matched_alerts_total": len(matched_alert_indices),
        "rule_hits_summary": rule_hits_summary,
        "per_injection": per_injection,
    }
    report["markdown"] = format_wazuh_verification_markdown(report)
    return report


def compare_detection_runs(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compute a Before/After regression diff between two Wazuh verification or benchmark reports."""
    def _det_rate(rep: dict[str, Any]) -> float:
        if "detection_rate_pct" in rep:
            return float(rep.get("detection_rate_pct") or 0.0)
        return float(rep.get("malicious_detection_rate_pct") or 0.0)

    base_rate = _det_rate(baseline)
    curr_rate = _det_rate(current)
    rate_delta = round(curr_rate - base_rate, 1)

    base_lat = baseline.get("mean_detection_latency_seconds")
    curr_lat = current.get("mean_detection_latency_seconds")
    lat_delta: float | None = None
    if isinstance(base_lat, (int, float)) and isinstance(curr_lat, (int, float)):
        lat_delta = round(float(curr_lat) - float(base_lat), 2)

    base_sc: dict[str, bool] = {}
    for item in baseline.get("per_injection") or []:
        if isinstance(item, dict) and item.get("scenario_id"):
            sid = str(item["scenario_id"])
            base_sc[sid] = base_sc.get(sid, False) or bool(item.get("detected"))

    curr_sc: dict[str, bool] = {}
    for item in current.get("per_injection") or []:
        if isinstance(item, dict) and item.get("scenario_id"):
            sid = str(item["scenario_id"])
            curr_sc[sid] = curr_sc.get(sid, False) or bool(item.get("detected"))

    newly_detected = sorted(s for s, ok in curr_sc.items() if ok and not base_sc.get(s, False))
    regressed = sorted(s for s, ok in base_sc.items() if ok and s in curr_sc and not curr_sc[s])

    def _rule_set(rep: dict[str, Any]) -> set[str]:
        out: set[str] = set()
        for rh in rep.get("rule_hits_summary") or []:
            if isinstance(rh, dict) and rh.get("rule_id"):
                out.add(str(rh["rule_id"]))
        for pr in rep.get("per_rule") or []:
            if isinstance(pr, dict) and pr.get("matched") and pr.get("rule_id"):
                out.add(str(pr["rule_id"]))
        return out

    newly_triggered_rules = sorted(_rule_set(current) - _rule_set(baseline))

    sign = "+" if rate_delta >= 0 else ""
    lines = [
        "### Before / After Detection Regression Diff",
        f"- **Detection Rate**: `{base_rate:.1f}%` → **`{curr_rate:.1f}%`** (`{sign}{rate_delta:.1f}%`)",
    ]
    if lat_delta is not None:
        l_sign = "+" if lat_delta >= 0 else ""
        lines.append(f"- **Mean Latency**: `{base_lat}s` → `{curr_lat}s` (`{l_sign}{lat_delta}s`)")
    if newly_detected:
        lines.append(f"- **Newly Detected Scenarios**: {', '.join(f'`{s}`' for s in newly_detected)}")
    if regressed:
        lines.append(f"- **Regressed Scenarios**: {', '.join(f'`{s}`' for s in regressed)}")
    if newly_triggered_rules:
        lines.append(f"- **Newly Triggered Rules**: {', '.join(f'`{r}`' for r in newly_triggered_rules)}")

    return {
        "baseline_detection_rate_pct": round(base_rate, 1),
        "current_detection_rate_pct": round(curr_rate, 1),
        "detection_rate_delta_pct": rate_delta,
        "latency_delta_seconds": lat_delta,
        "newly_detected_scenarios": newly_detected,
        "regressed_scenarios": regressed,
        "newly_triggered_rules": newly_triggered_rules,
        "summary_markdown": "\n".join(lines),
    }
