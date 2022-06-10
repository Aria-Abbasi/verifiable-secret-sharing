"""Environment-driven configuration for the ceremony ledger service."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from vss_core.errors import UnknownGroupError
from vss_core.groups import get_group

LOG_LEVELS = ("debug", "info", "warning", "error", "critical")


def _read_int(
    env: Mapping[str, str],
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime configuration resolved once at process start."""

    host: str
    port: int
    database_path: Path
    log_level: str
    default_group: str
    cors_origins: tuple[str, ...]
    max_request_bytes: int

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        host = source.get("VSS_HOST", "127.0.0.1").strip() or "127.0.0.1"
        port = _read_int(source, "VSS_PORT", 8000, minimum=1, maximum=65535)
        database_path = Path(source.get("VSS_DATABASE_PATH", ".data/vss.db")).expanduser()
        log_level = source.get("VSS_LOG_LEVEL", "info").lower().strip()
        if log_level not in LOG_LEVELS:
            raise ValueError(f"VSS_LOG_LEVEL must be one of {LOG_LEVELS}, got {log_level!r}")
        default_group = source.get("VSS_DEFAULT_GROUP", "rfc3526-2048").strip()
        try:
            get_group(default_group)
        except UnknownGroupError as exc:
            raise ValueError(f"VSS_DEFAULT_GROUP is not a known group: {default_group}") from exc
        raw_origins = source.get("VSS_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173")
        cors_origins = tuple(origin.strip() for origin in raw_origins.split(",") if origin.strip())
        max_request_bytes = _read_int(
            source, "VSS_MAX_REQUEST_BYTES", 262144, minimum=1024, maximum=16 * 1024 * 1024
        )
        return cls(
            host=host,
            port=port,
            database_path=database_path,
            log_level=log_level,
            default_group=default_group,
            cors_origins=cors_origins,
            max_request_bytes=max_request_bytes,
        )
