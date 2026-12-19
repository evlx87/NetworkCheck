from .agents import router as agents_router
from .reports import router as reports_router
from .devices import router as devices_router
from .alerts import router as alerts_router

__all__ = [
    "agents_router",
    "reports_router",
    "devices_router", 
    "alerts_router"
]
