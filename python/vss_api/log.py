"""JSON-lines structured logging.

Every record is a single JSON object so that the service can be shipped straight
into Loki, CloudWatch or any other line-oriented collector. Request logs carry a
correlation id, method, path, status and duration; payload bodies (which may hold
secrets or shares) are never logged.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

LOGGER_NAME = "vss_api"
_EXTRA_FIELDS = (
    "requestId",
    "method",
    "path",
    "status",
    "durationMs",
    "groupId",
    "threshold",
    "total",
    "ceremonyId",
    "errorCode",
    "client",
)


class JsonFormatter(logging.Formatter):
    """Render log records as compact JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in _EXTRA_FIELDS:
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"), default=str)


def configure_logging(level: str = "info") -> logging.Logger:
    """Configure the service logger exactly once and return it."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level.upper())
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    """Return the service logger, configuring a default handler if needed."""
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        configure_logging("info")
    return logger
