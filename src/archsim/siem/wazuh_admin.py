"""Wazuh Manager / Indexer HTTP Admin & Connectivity Probe Helpers.

Separated from ``archsim.siem.wazuh_agent`` to keep low-level agent protocol/fleet
transport distinct from Manager API (:55000) and Indexer (:9200) maintenance.
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx

from archsim.siem.sinks import SinkError

_SAFE_RULE_FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}\.xml$")


def _validate_rule_filename(filename: str) -> str:
    cleaned = (filename or "").strip()
    if not cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned or not _SAFE_RULE_FILE_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid Wazuh rule filename '{filename}'. Expected a bare filename ending in .xml (no path separators)."
        )
    return cleaned


def _authenticate_manager_api(
    client: httpx.Client,
    base_url: str,
    api_username: str,
    api_password: str,
) -> str:
    r_auth = client.post(
        f"{base_url}/security/user/authenticate",
        params={"raw": "true"},
        auth=(api_username, api_password),
    )
    if r_auth.status_code != 200 or not r_auth.text.strip():
        raise SinkError(f"Wazuh Manager API auth failed (HTTP {r_auth.status_code}).")
    return r_auth.text.strip()


def _wait_for_manager_ready(
    cleaned_host: str,
    *,
    base_url: str,
    api_username: str,
    api_password: str,
    remoted_port: int = 1514,
    auth_port: int = 1515,
    wait_ready_seconds: float = 45.0,
    verify_tls: bool = False,
) -> bool:
    deadline = time.monotonic() + wait_ready_seconds
    saw_down = False
    time.sleep(min(2.0, wait_ready_seconds))
    while time.monotonic() < deadline:
        api_up = False
        try:
            with httpx.Client(verify=verify_tls, timeout=2.5) as probe_client:
                r_p_auth = probe_client.post(
                    f"{base_url}/security/user/authenticate",
                    params={"raw": "true"},
                    auth=(api_username, api_password),
                )
                if r_p_auth.status_code == 200 and r_p_auth.text.strip():
                    p_tok = r_p_auth.text.strip()
                    r_st = probe_client.get(
                        f"{base_url}/manager/status",
                        headers={"Authorization": f"Bearer {p_tok}"},
                    )
                    if r_st.status_code == 200:
                        st_items = r_st.json().get("data", {}).get("affected_items", [])
                        if st_items and all(
                            st_items[0].get(d) == "running"
                            for d in ("wazuh-authd", "wazuh-remoted", "wazuh-db")
                        ):
                            api_up = True
        except httpx.HTTPError:
            saw_down = True

        if not api_up:
            saw_down = True
        elif saw_down or (time.monotonic() + 20.0) >= deadline:
            probe = probe_wazuh_connection(
                cleaned_host,
                port=remoted_port,
                auth_port=auth_port,
                verify_tls=verify_tls,
                timeout=2.5,
            )
            if probe["ok"]:
                time.sleep(2.0)
                return True
        time.sleep(1.5)
    return False


def probe_wazuh_connection(
    host: str,
    port: int = 1514,
    auth_port: int = 1515,
    *,
    verify_tls: bool = False,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Probe reachability of Wazuh ``authd`` (1515/tcp TLS) and ``remoted`` (1514/tcp)."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    try:
        cleaned = _validate_manager_host(host)
    except SinkError as exc:
        return {
            "ok": False,
            "host": host.strip(),
            "port": port,
            "auth_port": auth_port,
            "authd_ok": False,
            "authd_error": str(exc),
            "remoted_ok": False,
            "remoted_error": str(exc),
        }

    authd_ok = False
    authd_error: str | None = None
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((cleaned, auth_port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=cleaned):
                authd_ok = True
    except (OSError, ssl.SSLError) as exc:
        authd_error = str(exc)

    remoted_ok = False
    remoted_error: str | None = None
    try:
        with socket.create_connection((cleaned, port), timeout=timeout):
            remoted_ok = True
    except OSError as exc:
        remoted_error = str(exc)

    return {
        "ok": authd_ok and remoted_ok,
        "host": cleaned,
        "port": port,
        "auth_port": auth_port,
        "authd_ok": authd_ok,
        "authd_error": authd_error,
        "remoted_ok": remoted_ok,
        "remoted_error": remoted_error,
    }


def _default_keystore_dir(base_dir: Path | None = None) -> Path:
    if base_dir is not None:
        return base_dir
    env_dir = os.environ.get("ARCHSIM_WAZUH_KEYSTORE_DIR", "").strip()
    return Path(env_dir) if env_dir else (Path.home() / ".archsim" / "wazuh_agents")


def _local_keystore_usage(base_dir: Path | None = None) -> tuple[int, int]:
    ks_dir = _default_keystore_dir(base_dir)
    if not ks_dir.is_dir():
        return 0, 0
    total_bytes = 0
    count = 0
    try:
        for p in ks_dir.iterdir():
            if p.is_file():
                total_bytes += p.stat().st_size
                count += 1
    except OSError:
        pass
    return total_bytes, count


def reset_wazuh_manager_agents(
    host: str,
    *,
    api_port: int = 55000,
    auth_port: int = 1515,
    remoted_port: int = 1514,
    api_username: str = "wazuh-wui",
    api_password: str,
    restart_manager: bool = True,
    wait_ready_seconds: float = 60.0,
    verify_tls: bool = False,
    timeout: float = 10.0,
    keystore_dir: Path | None = None,
) -> dict[str, Any]:
    """Delete all agents via Wazuh Manager API, clear local keystore, and restart manager so IDs reset to 001."""
    from archsim.siem.wazuh_agent import WazuhKeyStore, _validate_manager_host

    cleaned = _validate_manager_host(host)
    if not api_password:
        raise SinkError("Wazuh Manager API password is required to reset agents.")

    base_url = f"https://{cleaned}:{api_port}"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout) as client:
            r_auth = client.post(
                f"{base_url}/security/user/authenticate",
                params={"raw": "true"},
                auth=(api_username, api_password),
            )
            if r_auth.status_code != 200 or not r_auth.text.strip():
                raise SinkError(f"Wazuh Manager API auth failed (HTTP {r_auth.status_code}).")
            token = r_auth.text.strip()
            headers = {"Authorization": f"Bearer {token}"}

            r_del = client.delete(
                f"{base_url}/agents",
                params={"agents_list": "all", "status": "all", "older_than": "0s"},
                headers=headers,
            )
            if r_del.status_code >= 400:
                raise SinkError(f"Wazuh agent bulk delete failed (HTTP {r_del.status_code}): {r_del.text[:200]}")
            del_payload = r_del.json() if r_del.content else {}
            affected = del_payload.get("data", {}).get("affected_items", []) if isinstance(del_payload, dict) else []
            deleted_count = len(affected) if isinstance(affected, list) else 0

            restarted = False
            if restart_manager:
                r_rst = client.put(f"{base_url}/manager/restart", headers=headers)
                if r_rst.status_code >= 400:
                    raise SinkError(f"Wazuh manager restart failed (HTTP {r_rst.status_code}): {r_rst.text[:200]}")
                restarted = True
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Manager API request failed ({base_url}): {exc}") from exc

    ks = WazuhKeyStore(cleaned, auth_port, base_dir=keystore_dir)
    cleared_ks = ks.clear()

    manager_ready = not restarted
    if restarted and wait_ready_seconds > 0:
        deadline = time.monotonic() + wait_ready_seconds
        saw_down = False
        time.sleep(min(2.0, wait_ready_seconds))
        while time.monotonic() < deadline:
            api_up = False
            try:
                with httpx.Client(verify=verify_tls, timeout=2.5) as probe_client:
                    r_p_auth = probe_client.post(
                        f"{base_url}/security/user/authenticate",
                        params={"raw": "true"},
                        auth=(api_username, api_password),
                    )
                    if r_p_auth.status_code == 200 and r_p_auth.text.strip():
                        p_tok = r_p_auth.text.strip()
                        r_st = probe_client.get(
                            f"{base_url}/manager/status",
                            headers={"Authorization": f"Bearer {p_tok}"},
                        )
                        if r_st.status_code == 200:
                            st_items = r_st.json().get("data", {}).get("affected_items", [])
                            if st_items and all(
                                st_items[0].get(d) == "running"
                                for d in ("wazuh-authd", "wazuh-remoted", "wazuh-db")
                            ):
                                api_up = True
            except httpx.HTTPError:
                saw_down = True

            if not api_up:
                saw_down = True
            elif saw_down or (time.monotonic() + 20.0) >= deadline:
                probe = probe_wazuh_connection(
                    cleaned,
                    port=remoted_port,
                    auth_port=auth_port,
                    verify_tls=verify_tls,
                    timeout=2.5,
                )
                if probe["ok"]:
                    time.sleep(2.0)
                    manager_ready = True
                    break
            time.sleep(1.5)

    return {
        "ok": True,
        "host": cleaned,
        "deleted_agents": deleted_count,
        "cleared_keystore": cleared_ks,
        "restarted_manager": restarted,
        "manager_ready": manager_ready,
    }


def get_wazuh_storage_stats(
    host: str,
    *,
    indexer_port: int = 9200,
    indexer_username: str = "admin",
    indexer_password: str,
    verify_tls: bool = False,
    timeout: float = 8.0,
    keystore_dir: Path | None = None,
) -> dict[str, Any]:
    """Query Wazuh Indexer ``wazuh-*`` index sizes/doc counts and local ArchSim keystore usage."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    cleaned = _validate_manager_host(host)
    if not indexer_password:
        raise SinkError("Wazuh Indexer password is required to inspect storage.")

    base_url = f"https://{cleaned}:{indexer_port}"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout, auth=(indexer_username, indexer_password)) as client:
            resp = client.get(f"{base_url}/_cat/indices/wazuh-*", params={"format": "json", "bytes": "b"})
            if resp.status_code == 404:
                raw_indices: list[dict[str, Any]] = []
            elif resp.status_code >= 400:
                raise SinkError(f"Wazuh Indexer query failed (HTTP {resp.status_code}): {resp.text[:200]}")
            else:
                parsed = resp.json()
                raw_indices = parsed if isinstance(parsed, list) else []
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Indexer request failed ({base_url}): {exc}") from exc

    indices_out: list[dict[str, Any]] = []
    alerts_bytes = 0
    alerts_docs = 0
    monitoring_bytes = 0
    monitoring_docs = 0
    total_bytes = 0
    for item in raw_indices:
        if not isinstance(item, dict):
            continue
        idx_name = str(item.get("index") or "")
        size_b = int(item.get("store.size") or 0)
        docs = int(item.get("docs.count") or 0)
        total_bytes += size_b
        if idx_name.startswith("wazuh-alerts-"):
            alerts_bytes += size_b
            alerts_docs += docs
        elif idx_name.startswith(("wazuh-monitoring-", "wazuh-statistics-")):
            monitoring_bytes += size_b
            monitoring_docs += docs
        indices_out.append(
            {
                "index": idx_name,
                "docs_count": docs,
                "store_bytes": size_b,
                "store_mb": round(size_b / (1024 * 1024), 2),
                "health": str(item.get("health") or ""),
            }
        )
    indices_out.sort(key=lambda x: x["store_bytes"], reverse=True)
    ks_bytes, ks_files = _local_keystore_usage(keystore_dir)
    return {
        "ok": True,
        "host": cleaned,
        "indexer_port": indexer_port,
        "alerts_bytes": alerts_bytes,
        "alerts_docs": alerts_docs,
        "monitoring_bytes": monitoring_bytes,
        "monitoring_docs": monitoring_docs,
        "total_wazuh_bytes": total_bytes,
        "total_wazuh_mb": round(total_bytes / (1024 * 1024), 2),
        "local_keystore_bytes": ks_bytes,
        "local_keystore_files": ks_files,
        "indices": indices_out,
    }


def purge_wazuh_logs(
    host: str,
    *,
    indexer_port: int = 9200,
    indexer_username: str = "admin",
    indexer_password: str,
    purge_alerts: bool = True,
    purge_monitoring: bool = True,
    purge_archives: bool = True,
    clear_local_keystore: bool = False,
    auth_port: int = 1515,
    verify_tls: bool = False,
    timeout: float = 15.0,
    keystore_dir: Path | None = None,
) -> dict[str, Any]:
    """Delete safe Wazuh telemetry indices (never ``.kibana*`` or security indices) to free disk space."""
    from archsim.siem.wazuh_agent import WazuhKeyStore, _validate_manager_host

    cleaned = _validate_manager_host(host)
    if not indexer_password:
        raise SinkError("Wazuh Indexer password is required to purge logs.")

    patterns: list[str] = []
    if purge_alerts:
        patterns.append("wazuh-alerts-*")
    if purge_monitoring:
        patterns.extend(("wazuh-monitoring-*", "wazuh-statistics-*"))
    if purge_archives:
        patterns.append("wazuh-archives-*")

    before_stats = get_wazuh_storage_stats(
        cleaned,
        indexer_port=indexer_port,
        indexer_username=indexer_username,
        indexer_password=indexer_password,
        verify_tls=verify_tls,
        timeout=timeout,
        keystore_dir=keystore_dir,
    )
    freed_est = 0
    for idx in before_stats["indices"]:
        name = idx["index"]
        if (
            (purge_alerts and name.startswith("wazuh-alerts-"))
            or (purge_monitoring and name.startswith(("wazuh-monitoring-", "wazuh-statistics-")))
            or (purge_archives and name.startswith("wazuh-archives-"))
        ):
            freed_est += int(idx["store_bytes"])

    deleted_patterns: list[str] = []
    base_url = f"https://{cleaned}:{indexer_port}"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout, auth=(indexer_username, indexer_password)) as client:
            for pat in patterns:
                resp = client.delete(f"{base_url}/{pat}")
                if resp.status_code == 404:
                    continue
                if resp.status_code >= 400:
                    raise SinkError(f"Failed deleting '{pat}' (HTTP {resp.status_code}): {resp.text[:200]}")
                deleted_patterns.append(pat)
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Indexer purge failed ({base_url}): {exc}") from exc

    cleared_ks = False
    if clear_local_keystore:
        cleared_ks = WazuhKeyStore(cleaned, auth_port, base_dir=keystore_dir).clear()

    return {
        "ok": True,
        "host": cleaned,
        "deleted_patterns": deleted_patterns,
        "freed_bytes_estimate": freed_est,
        "freed_mb_estimate": round(freed_est / (1024 * 1024), 2),
        "cleared_keystore": cleared_ks,
    }


def fetch_wazuh_custom_rule_file(
    host: str,
    filename: str = "z_archsim_lab_rules.xml",
    *,
    api_port: int = 55000,
    api_username: str = "wazuh-wui",
    api_password: str,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Fetch a custom rule XML file from Wazuh Manager API (``GET /rules/files/{filename}?raw=true``)."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    cleaned = _validate_manager_host(host)
    clean_name = _validate_rule_filename(filename)
    if not api_password:
        raise SinkError("Wazuh Manager API password is required to fetch rules.")

    base_url = f"https://{cleaned}:{api_port}"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout) as client:
            token = _authenticate_manager_api(client, base_url, api_username, api_password)
            headers = {"Authorization": f"Bearer {token}"}
            resp = client.get(
                f"{base_url}/rules/files/{clean_name}",
                params={"raw": "true"},
                headers=headers,
            )
            if resp.status_code == 404:
                return {
                    "ok": True,
                    "host": cleaned,
                    "filename": clean_name,
                    "exists": False,
                    "xml_content": "",
                }
            if resp.status_code >= 400:
                raise SinkError(
                    f"Wazuh rule fetch failed for '{clean_name}' (HTTP {resp.status_code}): {resp.text[:200]}"
                )
            return {
                "ok": True,
                "host": cleaned,
                "filename": clean_name,
                "exists": True,
                "xml_content": resp.text,
            }
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Manager API request failed ({base_url}): {exc}") from exc


def deploy_wazuh_custom_rule_file(
    host: str,
    filename: str,
    xml_content: str,
    *,
    api_port: int = 55000,
    api_username: str = "wazuh-wui",
    api_password: str,
    overwrite: bool = True,
    restart_manager: bool = True,
    wait_ready_seconds: float = 45.0,
    remoted_port: int = 1514,
    auth_port: int = 1515,
    verify_tls: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Validate XML locally and deploy a custom rule file to Wazuh Manager (``PUT /rules/files/{filename}``)."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    cleaned = _validate_manager_host(host)
    clean_name = _validate_rule_filename(filename)
    if not xml_content or not xml_content.strip():
        raise ValueError("Wazuh rule XML content must not be empty.")
    try:
        ET.fromstring(f"<root>{xml_content}</root>")
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Wazuh rule XML: {exc}") from exc
    if not api_password:
        raise SinkError("Wazuh Manager API password is required to deploy rules.")

    body_bytes = xml_content.encode("utf-8")
    base_url = f"https://{cleaned}:{api_port}"
    restarted = False
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout) as client:
            token = _authenticate_manager_api(client, base_url, api_username, api_password)
            headers = {"Authorization": f"Bearer {token}"}
            resp = client.put(
                f"{base_url}/rules/files/{clean_name}",
                params={"overwrite": "true" if overwrite else "false"},
                content=body_bytes,
                headers={**headers, "Content-Type": "application/octet-stream"},
            )
            if resp.status_code >= 400:
                raise SinkError(
                    f"Wazuh rule deploy failed for '{clean_name}' (HTTP {resp.status_code}): {resp.text[:200]}"
                )
            if restart_manager:
                r_rst = client.put(f"{base_url}/manager/restart", headers=headers)
                if r_rst.status_code >= 400:
                    raise SinkError(
                        f"Wazuh manager restart failed (HTTP {r_rst.status_code}): {r_rst.text[:200]}"
                    )
                restarted = True
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Manager API request failed ({base_url}): {exc}") from exc

    manager_ready = not restarted
    if restarted and wait_ready_seconds > 0:
        manager_ready = _wait_for_manager_ready(
            cleaned,
            base_url=base_url,
            api_username=api_username,
            api_password=api_password,
            remoted_port=remoted_port,
            auth_port=auth_port,
            wait_ready_seconds=wait_ready_seconds,
            verify_tls=verify_tls,
        )

    return {
        "ok": True,
        "host": cleaned,
        "filename": clean_name,
        "bytes_written": len(body_bytes),
        "restarted_manager": restarted,
        "manager_ready": manager_ready,
    }


def run_wazuh_api_logtest(
    host: str,
    events: list[str],
    *,
    api_port: int = 55000,
    api_username: str = "wazuh-wui",
    api_password: str,
    log_format: str = "syslog",
    location: str = "/var/log/archsim.json",
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run raw log lines through Wazuh Manager API ``PUT /logtest`` with stateful session token reuse."""
    from archsim.siem.wazuh_agent import _validate_manager_host

    cleaned = _validate_manager_host(host)
    if not api_password:
        raise SinkError("Wazuh Manager API password is required for Wazuh logtest.")

    clean_events = [str(ev) for ev in events if str(ev).strip()]
    base_url = f"https://{cleaned}:{api_port}"
    results: list[dict[str, Any]] = []
    session_token: str | None = None

    try:
        with httpx.Client(verify=verify_tls, timeout=timeout) as client:
            token = _authenticate_manager_api(client, base_url, api_username, api_password)
            headers = {"Authorization": f"Bearer {token}"}
            try:
                for line in clean_events:
                    payload: dict[str, Any] = {
                        "event": line,
                        "log_format": log_format,
                        "location": location,
                    }
                    if session_token:
                        payload["token"] = session_token
                    resp = client.put(f"{base_url}/logtest", json=payload, headers=headers)
                    if resp.status_code >= 400:
                        raise SinkError(f"Wazuh logtest failed (HTTP {resp.status_code}): {resp.text[:200]}")
                    body = resp.json() if resp.content else {}
                    data = body.get("data", {}) if isinstance(body, dict) else {}
                    if isinstance(data, dict) and data.get("token"):
                        session_token = str(data["token"])
                    out = data.get("output", {}) if isinstance(data, dict) and isinstance(data.get("output"), dict) else {}
                    dec = out.get("decoder", {}) if isinstance(out.get("decoder"), dict) else {}
                    rule = out.get("rule", {}) if isinstance(out.get("rule"), dict) else {}
                    mitre_raw = rule.get("mitre")
                    mitre_ids = (
                        [str(m) for m in mitre_raw.get("id", [])]
                        if isinstance(mitre_raw, dict) and isinstance(mitre_raw.get("id"), list)
                        else []
                    )
                    groups = [str(g) for g in rule.get("groups", [])] if isinstance(rule.get("groups"), list) else []
                    raw_lvl = rule.get("level")
                    level = int(raw_lvl) if isinstance(raw_lvl, (int, float)) and not isinstance(raw_lvl, bool) else 0
                    msgs = [str(m) for m in data.get("messages", [])] if isinstance(data, dict) and isinstance(data.get("messages"), list) else []
                    results.append(
                        {
                            "event_preview": line[:160],
                            "decoder": str(dec.get("name") or "") or None,
                            "rule_id": str(rule.get("id") or "") or None,
                            "rule_level": level if rule.get("id") else None,
                            "rule_description": str(rule.get("description") or "") or None,
                            "rule_groups": groups,
                            "mitre_ids": mitre_ids,
                            "alert": bool(data.get("alert")) if isinstance(data, dict) else False,
                            "messages": msgs,
                        }
                    )
            finally:
                if session_token:
                    try:
                        client.delete(f"{base_url}/logtest/sessions/{session_token}", headers=headers)
                    except httpx.HTTPError:
                        pass
    except httpx.HTTPError as exc:
        raise SinkError(f"Wazuh Manager API request failed ({base_url}): {exc}") from exc

    matched = sum(1 for r in results if r.get("rule_id"))
    alerted = sum(1 for r in results if r.get("alert"))
    return {
        "ok": True,
        "host": cleaned,
        "tested_lines": len(clean_events),
        "matched_lines": matched,
        "alert_lines": alerted,
        "results": results,
    }
