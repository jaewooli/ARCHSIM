from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from archsim.parsers import InputFormat

router = APIRouter(tags=["workspace"])

_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_MAX_ITEMS = 100
_STORE_LOCK = threading.Lock()


def get_workspace_dir() -> Path:
    env_dir = os.environ.get("ARCHSIM_WORKSPACE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".archsim" / "workspace"


def _store_path(kind: str) -> Path:
    d = get_workspace_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{kind}.json"


def _load_items(kind: str) -> list[dict[str, Any]]:
    path = _store_path(kind)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_items(kind: str, items: list[dict[str, Any]]) -> None:
    path = _store_path(kind)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(items[:_MAX_ITEMS], ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _make_item_id(raw_id: str | None, prefix: str) -> str:
    if raw_id and _ID_RE.fullmatch(raw_id.strip()):
        return raw_id.strip()
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class SaveTopologyRequest(BaseModel):
    id: str | None = Field(default=None, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    format: InputFormat = "topology"
    content: str = Field(..., min_length=1, max_length=512_000)
    scale_config: dict[str, Any] | None = None


class SaveScenarioRequest(BaseModel):
    id: str | None = Field(default=None, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    scenario_id: str = Field(..., min_length=1, max_length=120)
    yaml: str = Field(..., min_length=1, max_length=256_000)
    step_count: int = Field(default=0, ge=0, le=500)
    topology_name: str | None = Field(default=None, max_length=120)


class RenameItemRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)


@router.get("/api/v1/workspace")
def api_get_workspace() -> dict[str, Any]:
    """List all persisted user topologies and custom attack scenarios."""
    return {
        "storage_dir": str(get_workspace_dir()),
        "topologies": _load_items("topologies"),
        "scenarios": _load_items("scenarios"),
    }


@router.post("/api/v1/workspace/topologies")
def api_save_topology(req: SaveTopologyRequest) -> dict[str, Any]:
    """Save or update a user topology on disk."""
    with _STORE_LOCK:
        items = _load_items("topologies")
        item_id = _make_item_id(req.id, "topo")
        now = _now_iso()
        existing = next((it for it in items if it.get("id") == item_id), None)
        record = {
            "id": item_id,
            "name": req.name.strip(),
            "format": req.format,
            "content": req.content,
            "scale_config": req.scale_config,
            "created_at": existing.get("created_at", now) if existing else now,
            "updated_at": now,
        }
        items = [record, *[it for it in items if it.get("id") != item_id]][: _MAX_ITEMS]
        _save_items("topologies", items)
        return {"item": record, "count": len(items)}


@router.patch("/api/v1/workspace/topologies/{item_id}")
def api_rename_topology(item_id: str, req: RenameItemRequest) -> dict[str, Any]:
    if not _ID_RE.fullmatch(item_id):
        raise HTTPException(status_code=400, detail="Invalid topology item ID.")
    with _STORE_LOCK:
        items = _load_items("topologies")
        target = next((it for it in items if it.get("id") == item_id), None)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Topology '{item_id}' not found.")
        target["name"] = req.name.strip()
        target["updated_at"] = _now_iso()
        _save_items("topologies", items)
        return {"item": target}


@router.delete("/api/v1/workspace/topologies/{item_id}")
def api_delete_topology(item_id: str) -> dict[str, Any]:
    if not _ID_RE.fullmatch(item_id):
        raise HTTPException(status_code=400, detail="Invalid topology item ID.")
    with _STORE_LOCK:
        items = _load_items("topologies")
        remaining = [it for it in items if it.get("id") != item_id]
        if len(remaining) == len(items):
            raise HTTPException(status_code=404, detail=f"Topology '{item_id}' not found.")
        _save_items("topologies", remaining)
        return {"deleted": item_id, "count": len(remaining)}


@router.post("/api/v1/workspace/scenarios")
def api_save_scenario(req: SaveScenarioRequest) -> dict[str, Any]:
    """Save or update a user custom attack scenario on disk."""
    with _STORE_LOCK:
        items = _load_items("scenarios")
        item_id = _make_item_id(req.id, "sc")
        now = _now_iso()
        existing = next((it for it in items if it.get("id") == item_id), None)
        record = {
            "id": item_id,
            "name": req.name.strip(),
            "scenario_id": req.scenario_id.strip(),
            "yaml": req.yaml,
            "step_count": req.step_count,
            "topology_name": req.topology_name.strip() if req.topology_name else None,
            "created_at": existing.get("created_at", now) if existing else now,
            "updated_at": now,
        }
        items = [record, *[it for it in items if it.get("id") != item_id]][: _MAX_ITEMS]
        _save_items("scenarios", items)
        return {"item": record, "count": len(items)}


@router.patch("/api/v1/workspace/scenarios/{item_id}")
def api_rename_scenario(item_id: str, req: RenameItemRequest) -> dict[str, Any]:
    if not _ID_RE.fullmatch(item_id):
        raise HTTPException(status_code=400, detail="Invalid scenario item ID.")
    with _STORE_LOCK:
        items = _load_items("scenarios")
        target = next((it for it in items if it.get("id") == item_id), None)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Scenario '{item_id}' not found.")
        target["name"] = req.name.strip()
        target["updated_at"] = _now_iso()
        _save_items("scenarios", items)
        return {"item": target}


@router.delete("/api/v1/workspace/scenarios/{item_id}")
def api_delete_scenario(item_id: str) -> dict[str, Any]:
    if not _ID_RE.fullmatch(item_id):
        raise HTTPException(status_code=400, detail="Invalid scenario item ID.")
    with _STORE_LOCK:
        items = _load_items("scenarios")
        remaining = [it for it in items if it.get("id") != item_id]
        if len(remaining) == len(items):
            raise HTTPException(status_code=404, detail=f"Scenario '{item_id}' not found.")
        _save_items("scenarios", remaining)
        return {"deleted": item_id, "count": len(remaining)}


_MAX_AAR_HISTORY = 50


class SaveAarHistoryRequest(BaseModel):
    id: str | None = Field(default=None, max_length=64)
    mission_id: str | None = Field(default=None, max_length=128)
    mission_title: str = Field(..., min_length=1, max_length=160)
    architecture_name: str = Field(default="", max_length=160)
    grade: str = Field(..., min_length=1, max_length=4)
    score: float = Field(..., ge=0.0, le=100.0)
    mttr_seconds: float | None = None
    contained_injections: int = Field(default=0, ge=0)
    total_injections: int = Field(default=0, ge=0)
    early_interception_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    false_positives: int = Field(default=0, ge=0)
    generated_at: str | None = Field(default=None, max_length=64)
    markdown: str = Field(default="", max_length=128_000)


def _compute_best_by_mission(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    best: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    for it in items:
        mid = str(it.get("mission_id") or "").strip()
        if not mid:
            continue
        counts[mid] = counts.get(mid, 0) + 1
        sc = float(it.get("score") or 0.0)
        cur = best.get(mid)
        if cur is None or sc > float(cur.get("score") or 0.0):
            best[mid] = {
                "grade": str(it.get("grade") or "F"),
                "score": round(sc, 1),
                "mttr_seconds": it.get("mttr_seconds"),
                "saved_at": it.get("saved_at"),
            }
    for mid, rec in best.items():
        rec["runs"] = counts.get(mid, 1)
    return best


@router.get("/api/v1/workspace/aar-history")
def api_get_aar_history() -> dict[str, Any]:
    """List persisted After-Action Report runs and best score per mission."""
    items = _load_items("aar_history")[:_MAX_AAR_HISTORY]
    return {"items": items, "best_by_mission": _compute_best_by_mission(items)}


@router.post("/api/v1/workspace/aar-history")
def api_save_aar_history(req: SaveAarHistoryRequest) -> dict[str, Any]:
    """Persist an After-Action Report run on disk."""
    with _STORE_LOCK:
        items = _load_items("aar_history")
        item_id = _make_item_id(req.id, "aar")
        now = _now_iso()
        record = {
            "id": item_id,
            "mission_id": req.mission_id.strip() if req.mission_id else None,
            "mission_title": req.mission_title.strip(),
            "architecture_name": req.architecture_name.strip(),
            "grade": req.grade.strip().upper(),
            "score": round(req.score, 1),
            "mttr_seconds": req.mttr_seconds,
            "contained_injections": req.contained_injections,
            "total_injections": req.total_injections,
            "early_interception_pct": round(req.early_interception_pct, 1),
            "false_positives": req.false_positives,
            "generated_at": req.generated_at or now,
            "saved_at": now,
            "markdown": req.markdown,
        }
        items = [record, *[it for it in items if it.get("id") != item_id]][:_MAX_AAR_HISTORY]
        _save_items("aar_history", items)
        return {
            "item": record,
            "count": len(items),
            "best_by_mission": _compute_best_by_mission(items),
        }


@router.delete("/api/v1/workspace/aar-history/{item_id}")
def api_delete_aar_history(item_id: str) -> dict[str, Any]:
    if not _ID_RE.fullmatch(item_id):
        raise HTTPException(status_code=400, detail="Invalid AAR history item ID.")
    with _STORE_LOCK:
        items = _load_items("aar_history")
        remaining = [it for it in items if it.get("id") != item_id]
        if len(remaining) == len(items):
            raise HTTPException(status_code=404, detail=f"AAR history item '{item_id}' not found.")
        _save_items("aar_history", remaining)
        return {
            "deleted": item_id,
            "count": len(remaining),
            "best_by_mission": _compute_best_by_mission(remaining),
        }
