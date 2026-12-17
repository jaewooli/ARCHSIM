"""Unified entry point for parsing YAML/JSON topologies, Terraform, Kubernetes, and natural language."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml

from archsim.llm import LLMClient
from archsim.models import ArchitectureSpec
from archsim.parsers.docker_compose import is_docker_compose_dict, parse_docker_compose_text
from archsim.parsers.kubernetes import parse_kubernetes_text
from archsim.parsers.natural_language import parse_natural_language
from archsim.parsers.terraform import is_terraform_json, is_terraform_json_config, parse_terraform_text
from archsim.parsers.topology import parse_topology_text

InputFormat = Literal["auto", "topology", "terraform", "kubernetes", "docker_compose", "natural_language"]


def _is_valid_topology_mapping(obj: dict[str, Any]) -> bool:
    return isinstance(obj.get("components"), list)


def _is_valid_k8s_mapping(obj: dict[str, Any]) -> bool:
    return isinstance(obj.get("apiVersion"), str) and isinstance(obj.get("kind"), str)


def _is_valid_tf_json_config_mapping(obj: dict[str, Any]) -> bool:
    if not is_terraform_json_config(obj):
        return False
    return any(
        isinstance(obj.get(k), (dict, list))
        for k in ("resource", "module", "data", "variable", "locals", "output")
    )


def detect_format(text: str, filename: str | None = None) -> InputFormat:
    if filename:
        lower = Path(filename).name.lower()
        if lower.endswith(".tf") or lower.endswith(".hcl") or lower.endswith(".tf.json"):
            return "terraform"
        if re.fullmatch(r"(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml", lower):
            return "docker_compose"
        if lower.endswith(".txt") or lower.endswith(".md"):
            return "natural_language"

    stripped = text.strip()
    if re.search(r'(?m)^\s*(resource|module)\s+"[^"]+"', stripped) and "{" in stripped:
        return "terraform"

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                if is_terraform_json(obj) or _is_valid_tf_json_config_mapping(obj):
                    return "terraform"
                if _is_valid_k8s_mapping(obj):
                    return "kubernetes"
                if is_docker_compose_dict(obj):
                    return "docker_compose"
                if _is_valid_topology_mapping(obj):
                    return "topology"
        except json.JSONDecodeError:
            pass

    if stripped.startswith("{") or ":" in stripped:
        try:
            docs = list(yaml.safe_load_all(stripped))
            dict_docs = [d for d in docs if isinstance(d, dict)]
            if dict_docs:
                if any(_is_valid_k8s_mapping(d) for d in dict_docs):
                    return "kubernetes"
                if any(is_docker_compose_dict(d) for d in dict_docs):
                    return "docker_compose"
                if any(_is_valid_topology_mapping(d) for d in dict_docs):
                    return "topology"
        except yaml.YAMLError:
            pass

    return "natural_language"


def parse_architecture_text(
    text: str,
    fmt: InputFormat = "auto",
    name: str | None = None,
    filename: str | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    base_dir: Path | None = None,
) -> ArchitectureSpec:
    if not text or not text.strip():
        raise ValueError("Architecture input text must not be empty.")
    resolved = detect_format(text, filename=filename) if fmt == "auto" else fmt
    if resolved == "topology":
        spec = parse_topology_text(text)
    elif resolved == "terraform":
        spec = parse_terraform_text(
            text,
            name=name or (Path(filename).stem if filename else "Terraform Infra"),
            base_dir=base_dir,
        )
    elif resolved == "kubernetes":
        spec = parse_kubernetes_text(text, name=name or (Path(filename).stem if filename else "Kubernetes Infra"))
    elif resolved == "docker_compose":
        spec = parse_docker_compose_text(
            text,
            name=name or (Path(filename).stem if filename else "Docker Compose Stack"),
        )
    elif resolved == "natural_language":
        spec = parse_natural_language(
            text,
            name=name or "Natural Language Architecture",
            llm_client=llm_client,
            use_llm=use_llm,
            allow_fallback=allow_fallback,
        )
    else:
        raise ValueError(f"Unsupported input format: {resolved}")

    if name and resolved == "topology":
        spec.name = name
    return spec


def _is_compose_filename(name: str) -> bool:
    return bool(re.fullmatch(r"(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml", name.lower()))


def parse_architecture_path(
    path: str | Path,
    fmt: InputFormat = "auto",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> ArchitectureSpec:
    p = Path(path)
    if p.is_dir():
        if fmt in ("auto", "terraform"):
            tf_files = sorted(p.glob("*.tf"))
            if tf_files:
                combined = "\n\n".join(f.read_text(encoding="utf-8") for f in tf_files)
                return parse_terraform_text(combined, name=p.name, base_dir=p)
            tf_json_files = sorted(p.glob("*.tf.json"))
            if tf_json_files:
                if len(tf_json_files) == 1:
                    return parse_terraform_text(
                        tf_json_files[0].read_text(encoding="utf-8"),
                        name=p.name,
                        base_dir=p,
                    )
                import json as _json

                merged_tf: dict[str, object] = {}
                for f in tf_json_files:
                    doc = _json.loads(f.read_text(encoding="utf-8"))
                    if isinstance(doc, dict):
                        for k, v in doc.items():
                            if k in merged_tf and isinstance(merged_tf[k], dict) and isinstance(v, dict):
                                merged_tf[k] = {**merged_tf[k], **v}  # type: ignore[dict-item]
                            elif k in merged_tf and isinstance(merged_tf[k], list) and isinstance(v, list):
                                merged_tf[k] = [*merged_tf[k], *v]  # type: ignore[misc]
                            else:
                                merged_tf[k] = v
                return parse_terraform_text(
                    _json.dumps(merged_tf),
                    name=p.name,
                    base_dir=p,
                )
        if fmt in ("auto", "docker_compose"):
            for compose_name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                compose_path = p / compose_name
                if compose_path.is_file():
                    return parse_architecture_text(
                        compose_path.read_text(encoding="utf-8"),
                        fmt="docker_compose",
                        name=p.name,
                        filename=compose_path.name,
                        llm_client=llm_client,
                        use_llm=use_llm,
                        allow_fallback=allow_fallback,
                        base_dir=p,
                    )
        yaml_files = sorted(list(p.glob("*.yaml")) + list(p.glob("*.yml")))
        if fmt == "kubernetes":
            yaml_files = [f for f in yaml_files if not _is_compose_filename(f.name)]
        if yaml_files:
            if fmt == "topology" and len(yaml_files) > 1:
                merged_docs = [yaml.safe_load(f.read_text(encoding="utf-8")) for f in yaml_files]
                combined_comps: list[object] = []
                combined_edges: list[object] = []
                for doc in merged_docs:
                    if isinstance(doc, dict):
                        if isinstance(doc.get("components"), list):
                            combined_comps.extend(doc["components"])
                        if isinstance(doc.get("edges"), list):
                            combined_edges.extend(doc["edges"])
                        if isinstance(doc.get("connections"), list):
                            combined_edges.extend(doc["connections"])
                merged_yaml = yaml.safe_dump({"name": p.name, "components": combined_comps, "edges": combined_edges})
                return parse_architecture_text(
                    merged_yaml,
                    fmt="topology",
                    name=p.name,
                    llm_client=llm_client,
                    use_llm=use_llm,
                    allow_fallback=allow_fallback,
                    base_dir=p,
                )
            combined = "\n---\n".join(f.read_text(encoding="utf-8") for f in yaml_files)
            return parse_architecture_text(
                combined,
                fmt=fmt,
                name=p.name,
                llm_client=llm_client,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
                base_dir=p,
            )
        raise FileNotFoundError(f"No .tf, .tf.json, or .yaml/.yml files found in directory: {p}")

    text = p.read_text(encoding="utf-8")
    return parse_architecture_text(
        text,
        fmt=fmt,
        name=None,
        filename=p.name,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
        base_dir=p.parent,
    )
