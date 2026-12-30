from __future__ import annotations

import json
from typing import Any

import yaml

from archsim.catalog import ASSET_CATALOG
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)
from archsim.parsers.base import enrich_architecture


def _coerce_asset_type(raw: str) -> AssetType:
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "alb": "load_balancer",
        "nlb": "load_balancer",
        "elb": "load_balancer",
        "apigw": "api_gateway",
        "apigateway": "api_gateway",
        "api": "api_gateway",
        "cloudfront": "cdn",
        "wafv2": "waf",
        "k8s": "kubernetes",
        "eks": "kubernetes",
        "aks": "kubernetes",
        "gke": "kubernetes",
        "docker": "kubernetes",
        "container": "microservice",
        "ec2": "vm_server",
        "vm": "vm_server",
        "server": "vm_server",
        "lambda": "serverless",
        "rds": "database",
        "db": "database",
        "postgres": "database",
        "mysql": "database",
        "s3": "object_storage",
        "bucket": "object_storage",
        "blob": "object_storage",
        "gcs": "object_storage",
        "okta": "idp_sso",
        "entra": "idp_sso",
        "entra_id": "idp_sso",
        "azure_ad": "idp_sso",
        "sso": "idp_sso",
        "idp": "idp_sso",
        "ad": "active_directory",
        "laptop": "workstation",
        "endpoint": "workstation",
        "pc": "workstation",
        "crowdstrike": "edr",
        "defender": "edr",
        "sentinelone": "edr",
        "wazuh": "siem",
        "splunk": "siem",
        "opensearch": "siem",
        "fortigate": "firewall",
        "paloalto": "firewall",
        "github": "git_repo",
        "gitlab": "git_repo",
        "jenkins": "cicd",
        "github_actions": "cicd",
        "ecr": "container_registry",
        "vault": "secrets_manager",
        "kms": "secrets_manager",
        "secretsmanager": "secrets_manager",
        "ssh": "bastion",
        "jumpbox": "bastion",
        "redis": "cache",
        "mail": "email_gateway",
        "email": "email_gateway",
    }
    resolved = aliases.get(key, key)
    return AssetType(resolved)


def parse_topology_dict(
    data: dict[str, Any],
    source_format: str = "topology_yaml",
    *,
    infer_workstation: bool = True,
) -> ArchitectureSpec:
    name = str(data.get("name") or "Untitled Architecture")
    description = str(data.get("description") or "")
    raw_envs = data.get("environments")
    if raw_envs is None:
        environments = ["production"]
    elif isinstance(raw_envs, str):
        environments = [raw_envs.strip()] if raw_envs.strip() else ["production"]
    elif isinstance(raw_envs, list):
        environments = [str(e).strip() for e in raw_envs if str(e).strip()] or ["production"]
    else:
        raise ValueError("'environments' must be a list or string.")

    raw_components = data.get("components")
    if raw_components is None:
        raw_components = []
    if not isinstance(raw_components, list):
        raise ValueError("Topology field 'components' must be a list.")

    components: list[InfraComponent] = []
    warnings: list[str] = []
    for idx, item in enumerate(raw_components, start=1):
        if not isinstance(item, dict) or "type" not in item:
            raise ValueError(f"Component #{idx} must be a mapping containing a 'type' field.")
        asset_type = _coerce_asset_type(str(item["type"]))
        meta = ASSET_CATALOG[asset_type]
        raw_zone = item.get("zone")
        zone = NetworkZone(raw_zone) if raw_zone else meta.default_zone
        raw_sources = item.get("log_sources")
        if raw_sources is None:
            raw_sources = []
        if not isinstance(raw_sources, list):
            raise ValueError(f"Component #{idx} field 'log_sources' must be a list.")
        log_sources = [LogSourceType(s) for s in raw_sources]
        raw_tags = item.get("tags")
        if raw_tags is not None and not isinstance(raw_tags, dict):
            raise ValueError(f"Component #{idx} field 'tags' must be a mapping.")
        raw_meta = item.get("metadata")
        if raw_meta is not None and not isinstance(raw_meta, dict):
            raise ValueError(f"Component #{idx} field 'metadata' must be a mapping.")
        raw_vulns = item.get("vulnerabilities")
        vulns = (
            [str(v).strip() for v in raw_vulns if str(v).strip()]
            if isinstance(raw_vulns, list)
            else []
        )
        raw_crit = item.get("criticality")
        comp = InfraComponent(
            id=str(item.get("id") or f"{asset_type.value}_{idx}"),
            name=str(item.get("name") or item.get("id") or asset_type.value),
            type=asset_type,
            zone=zone,
            vendor=str(item.get("vendor") or meta.default_vendor),
            exposure=item.get("exposure") or meta.default_exposure,
            criticality=raw_crit if raw_crit in ("tier0_crown_jewel", "tier1_critical", "tier2_standard") else None,
            vulnerabilities=vulns,
            ip_address=str(item["ip_address"]) if item.get("ip_address") else None,
            fqdn=str(item["fqdn"]) if item.get("fqdn") else None,
            log_sources=log_sources,
            tags={str(k): str(v) for k, v in (raw_tags or {}).items()},
            metadata=dict(raw_meta or {}),
        )
        components.append(comp)

    valid_ids = {c.id for c in components}
    raw_edges_list: list[Any] = []
    for edge_key in ("edges", "connections"):
        val = data.get(edge_key)
        if val is not None:
            if not isinstance(val, list):
                raise ValueError(f"Topology field '{edge_key}' must be a list.")
            raw_edges_list.extend(val)

    edges: list[InfraEdge] = []
    for idx, edge in enumerate(raw_edges_list, start=1):
        if not isinstance(edge, dict):
            warnings.append(f"Skipped invalid edge #{idx}: expected mapping.")
            continue
        raw_src = edge.get("source") or edge.get("from")
        raw_dst = edge.get("target") or edge.get("to")
        if not raw_src or not raw_dst:
            warnings.append(f"Skipped edge #{idx}: missing 'source'/'from' or 'target'/'to'.")
            continue
        src = str(raw_src)
        dst = str(raw_dst)
        if src not in valid_ids or dst not in valid_ids:
            warnings.append(f"Skipped dangling edge '{src}' -> '{dst}': unknown component ID.")
            continue
        raw_ports = edge.get("allowed_ports")
        parsed_ports: list[int] = []
        if isinstance(raw_ports, list):
            for p in raw_ports:
                if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 and p not in parsed_ports:
                    parsed_ports.append(p)
        elif isinstance(edge.get("port"), int) and not isinstance(edge.get("port"), bool):
            p = int(edge["port"])
            if 1 <= p <= 65535:
                parsed_ports.append(p)
        proto_str = str(edge.get("protocol") or "https")
        raw_et = str(edge.get("edge_type") or "").strip().lower()
        if raw_et in ("network", "identity_trust"):
            edge_type_val: str = raw_et
        elif any(tok in proto_str.lower() for tok in ("saml", "oidc", "irsa", "iam", "sts", "kerberos", "trust")):
            edge_type_val = "identity_trust"
        else:
            edge_type_val = "network"
        edges.append(
            InfraEdge(
                source=src,
                target=dst,
                protocol=proto_str,
                edge_type=edge_type_val,  # type: ignore[arg-type]
                allowed_ports=parsed_ports,
                description=str(edge.get("description") or ""),
            )
        )

    spec = ArchitectureSpec(
        name=name,
        description=description,
        source_format=source_format,
        components=components,
        edges=edges,
        environments=environments,
        warnings=warnings,
    )
    return enrich_architecture(spec, infer_workstation=infer_workstation)


def parse_topology_text(text: str, source_format: str = "topology_yaml") -> ArchitectureSpec:
    stripped = text.strip()
    try:
        if stripped.startswith("{"):
            try:
                data = json.loads(stripped)
                source_format = "topology_json"
            except json.JSONDecodeError:
                data = yaml.safe_load(stripped)
        else:
            data = yaml.safe_load(stripped)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid topology YAML syntax: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        raise ValueError("Topology input must be a mapping containing a 'components' list.")
    return parse_topology_dict(data, source_format=source_format)
