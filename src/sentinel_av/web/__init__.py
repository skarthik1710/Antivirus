"""Local web dashboard (FastAPI + static SPA) for SentinelAV."""

from sentinel_av.web.app import create_app

__all__ = ["create_app"]
