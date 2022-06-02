"""Structured error hierarchy shared by the core, API and CLI layers.

Every failure exposes a stable, machine readable 'code' so that the Python SDK,
the HTTP API and the TypeScript SDK agree on failure semantics. 'details' always
contains JSON-safe values and never secret material.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class VssError(Exception):
    """Base class for every error raised by the SDK."""

    code = "vss_error"
    http_status = 400

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        """Return the structured representation used by the HTTP API."""
        return {"code": self.code, "message": self.message, "details": self.details}


class InvalidThresholdError(VssError):
    code = "invalid_threshold"


class InvalidTotalError(VssError):
    code = "invalid_total"


class InvalidShareIndexError(VssError):
    code = "invalid_share_index"


class DuplicateShareIndexError(VssError):
    code = "duplicate_share_index"


class InsufficientSharesError(VssError):
    code = "insufficient_shares"


class ShareOutOfRangeError(VssError):
    code = "share_out_of_range"


class SecretTooLargeError(VssError):
    code = "secret_too_large"


class DecodeError(VssError):
    code = "decode_error"


class UnknownGroupError(VssError):
    code = "unknown_group"


class ChecksumMismatchError(VssError):
    code = "checksum_mismatch"


class UnsupportedVersionError(VssError):
    code = "unsupported_version"


class InvalidPayloadError(VssError):
    code = "invalid_payload"


class UnknownFieldError(VssError):
    code = "unknown_field"


class CommitmentMismatchError(VssError):
    code = "commitment_mismatch"


class VerificationFailedError(VssError):
    code = "verification_failed"


class InvalidGroupError(VssError):
    code = "invalid_group"


class FieldError(VssError):
    code = "invalid_field_element"


class NotFoundError(VssError):
    code = "not_found"
    http_status = 404


class PayloadTooLargeError(VssError):
    code = "payload_too_large"
    http_status = 413
