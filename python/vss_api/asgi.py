"""ASGI entrypoint: 'uvicorn vss_api.asgi:app'."""

from __future__ import annotations

from .app import create_app

app = create_app()
