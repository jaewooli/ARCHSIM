"""FastAPI route modules grouped by domain (topology, simulate, live, llm, refine, replay, workspace)."""

from archsim.api.routes.live import router as live_router
from archsim.api.routes.llm import router as llm_router
from archsim.api.routes.refine import router as refine_router
from archsim.api.routes.replay import router as replay_router
from archsim.api.routes.simulate import router as simulate_router
from archsim.api.routes.topology import router as topology_router
from archsim.api.routes.workspace import router as workspace_router

__all__ = [
    "live_router",
    "llm_router",
    "refine_router",
    "replay_router",
    "simulate_router",
    "topology_router",
    "workspace_router",
]
