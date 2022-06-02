"""Canonical JSON serialization for split payloads.

The wire format is intentionally boring so that Python and TypeScript can agree on
it byte for byte:

* JSON object with lexicographically sorted keys and no insignificant whitespace;
* every big integer is a decimal string (never a JSON number, never hex);
* small integers (version, index, threshold, total, secretLength) are JSON numbers;
* a SHA-256 checksum over the canonical bytes of the body is appended last.

Canonical bytes = UTF-8(JSON with sorted keys, separators ',' and ':', no NaN).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

from .errors import (
    ChecksumMismatchError,
    InvalidPayloadError,
    UnknownFieldError,
    UnsupportedVersionError,
)
from .feldman import validate_commitments
from .field import ct_eq_bytes
from .groups import Group
from .types import Share, SplitResult, VerificationResult
from .validation import resolve_group, validate_shares

__all__ = [
    "VERSION",
    "canonical_json",
    "canonical_json_bytes",
    "compute_checksum",
    "dumps_split",
    "loads_split",
    "parse_split",
    "serialize_split",
    "serialize_verification",
    "split_body",
]

VERSION = 1
CHECKSUM_FIELD = "checksum"
SPLIT_FIELDS = frozenset(
    {
        "version",
        "group",
        "threshold",
        "total",
        "commitments",
        "shares",
        "secretLength",
        CHECKSUM_FIELD,
    }
)
SHARE_FIELDS = frozenset({"index", "value"})
DECIMAL_PATTERN = re.compile(r"^(0|[1-9][0-9]*)$")
CHECKSUM_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_PAYLOAD_CHARS = 2_000_000
MAX_DECIMAL_LENGTH = 700  # RFC 3526 p has 617 decimal digits; 700 leaves headroom.


def _reject_constant(value: str) -> None:
    raise InvalidPayloadError("non-finite numbers are not valid JSON", details={"value": value})


def canonical_json(value: Any) -> str:
    """Serialize value to canonical JSON (deterministic key order, no spaces)."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Canonical JSON encoded as UTF-8."""
    return canonical_json(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def split_body(result: SplitResult) -> dict[str, Any]:
    """Build the checksummed body of a split payload (no checksum field)."""
    return {
        "version": VERSION,
        "group": result.group.name,
        "threshold": result.threshold,
        "total": result.total,
        "secretLength": result.secret_length,
        "commitments": [str(commitment) for commitment in result.commitments],
        "shares": [{"index": share.index, "value": str(share.value)} for share in result.shares],
    }


def compute_checksum(body: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical bytes of a payload body."""
    checksummed = {key: value for key, value in body.items() if key != CHECKSUM_FIELD}
    return sha256_hex(canonical_json_bytes(checksummed))


def serialize_split(result: SplitResult) -> str:
    """Serialize a split result to a canonical JSON string with checksum."""
    body = split_body(result)
    payload = dict(body)
    payload[CHECKSUM_FIELD] = compute_checksum(body)
    return canonical_json(payload)


dumps_split = serialize_split


def _as_mapping(payload: str | bytes | bytearray | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidPayloadError("payload is not valid UTF-8") from exc
    if isinstance(payload, str):
        if len(payload) > MAX_PAYLOAD_CHARS:
            raise InvalidPayloadError("payload is too large", details={"length": len(payload)})
        try:
            parsed = json.loads(payload, parse_constant=_reject_constant)
        except (ValueError, RecursionError) as exc:
            # json.JSONDecodeError is a ValueError; oversized JSON integers raise
            # ValueError from the interpreter's int-conversion limit. Both are
            # untrusted input and must surface as a typed error.
            raise InvalidPayloadError(
                "payload is not valid JSON", details={"error": str(exc)}
            ) from exc
    elif isinstance(payload, Mapping):
        parsed = dict(payload)
    else:
        raise InvalidPayloadError("payload must be a JSON object")
    if not isinstance(parsed, dict):
        raise InvalidPayloadError("payload must be a JSON object")
    return parsed


def _require_int(container: Mapping[str, Any], field: str, minimum: int, maximum: int) -> int:
    if field not in container:
        raise InvalidPayloadError("missing required field", details={"field": field})
    value = container[field]
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidPayloadError(
            "field must be an integer", details={"field": field, "type": type(value).__name__}
        )
    if not minimum <= value <= maximum:
        raise InvalidPayloadError(
            "field is out of range",
            details={"field": field, "minimum": minimum, "maximum": maximum},
        )
    return value


def _parse_decimal_string(raw: Any, field: str, maximum: int) -> int:
    if not isinstance(raw, str) or not DECIMAL_PATTERN.match(raw):
        raise InvalidPayloadError(
            "field must be a canonical decimal string",
            details={"field": field},
        )
    if len(raw) > MAX_DECIMAL_LENGTH:
        raise InvalidPayloadError(
            "decimal string exceeds the maximum length",
            details={"field": field, "length": len(raw), "maximum": MAX_DECIMAL_LENGTH},
        )
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise InvalidPayloadError(
            "decimal string could not be parsed", details={"field": field}
        ) from exc
    if value > maximum:
        raise InvalidPayloadError(
            "field is out of range", details={"field": field, "maximum": maximum}
        )
    return value


def _require_decimal(container: Mapping[str, Any], field: str, maximum: int) -> int:
    if field not in container:
        raise InvalidPayloadError("missing required field", details={"field": field})
    return _parse_decimal_string(container[field], field, maximum)


def _require_string(container: Mapping[str, Any], field: str) -> str:
    if field not in container:
        raise InvalidPayloadError("missing required field", details={"field": field})
    value = container[field]
    if not isinstance(value, str):
        raise InvalidPayloadError("field must be a string", details={"field": field})
    return value


def _require_list(container: Mapping[str, Any], field: str) -> list[Any]:
    if field not in container:
        raise InvalidPayloadError("missing required field", details={"field": field})
    value = container[field]
    if not isinstance(value, list):
        raise InvalidPayloadError("field must be a list", details={"field": field})
    return value


def _require_exact_keys(mapping: Mapping[str, Any], allowed: frozenset[str], context: str) -> None:
    if not isinstance(mapping, Mapping):
        raise InvalidPayloadError("expected a JSON object", details={"context": context})
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise UnknownFieldError(
            "payload contains unknown fields", details={"context": context, "fields": unknown}
        )
    missing = sorted(allowed - set(mapping))
    if missing:
        raise InvalidPayloadError(
            "payload is missing required fields", details={"context": context, "fields": missing}
        )


def parse_split(payload: str | bytes | bytearray | Mapping[str, Any]) -> SplitResult:
    """Parse and strictly validate a canonical split payload."""
    document = _as_mapping(payload)
    unknown = sorted(set(document) - SPLIT_FIELDS)
    if unknown:
        raise UnknownFieldError(
            "payload contains unknown fields", details={"context": "split", "fields": unknown}
        )
    version = _require_int(document, "version", 0, 2**31 - 1)
    if version != VERSION:
        raise UnsupportedVersionError(
            "unsupported payload version", details={"version": version, "supported": VERSION}
        )
    group: Group = resolve_group(_require_string(document, "group"))
    threshold = _require_int(document, "threshold", 1, 255)
    total = _require_int(document, "total", 1, 255)
    if threshold > total:
        raise InvalidPayloadError(
            "threshold must not exceed total", details={"threshold": threshold, "total": total}
        )
    secret_length = _require_int(document, "secretLength", 0, group.max_secret_bytes)

    commitment_values = _require_list(document, "commitments")
    if len(commitment_values) != threshold:
        raise InvalidPayloadError(
            "commitment count must equal the threshold",
            details={"commitments": len(commitment_values), "threshold": threshold},
        )
    commitments = [
        _parse_decimal_string(raw, f"commitments[{position}]", group.p - 1)
        for position, raw in enumerate(commitment_values)
    ]
    validate_commitments(commitments, group, threshold=threshold)

    share_values = _require_list(document, "shares")
    if len(share_values) != total:
        raise InvalidPayloadError(
            "share count must equal total", details={"shares": len(share_values), "total": total}
        )
    shares: list[Share] = []
    for position, raw in enumerate(share_values):
        if not isinstance(raw, Mapping):
            raise InvalidPayloadError("share must be a JSON object", details={"position": position})
        unknown_share = sorted(set(raw) - SHARE_FIELDS)
        if unknown_share:
            raise UnknownFieldError(
                "share contains unknown fields",
                details={"position": position, "fields": unknown_share},
            )
        index = _require_int(raw, "index", 1, 255)
        value = _require_decimal(raw, "value", group.q - 1)
        shares.append(Share(index=index, value=value))
    validated_shares = validate_shares(shares, group)
    expected_indices = list(range(1, total + 1))
    if sorted(share.index for share in validated_shares) != expected_indices:
        raise InvalidPayloadError(
            "shares must carry consecutive indices 1..total",
            details={"expected": expected_indices},
        )

    checksum = _require_string(document, CHECKSUM_FIELD)
    if not CHECKSUM_PATTERN.match(checksum):
        raise InvalidPayloadError("checksum must be a lowercase hex SHA-256 digest")
    body = {key: value for key, value in document.items() if key != CHECKSUM_FIELD}
    expected_checksum = compute_checksum(body)
    if not ct_eq_bytes(checksum.encode("ascii"), expected_checksum.encode("ascii")):
        raise ChecksumMismatchError(
            "payload checksum does not match its contents",
            details={"expected": expected_checksum},
        )

    return SplitResult(
        group=group,
        threshold=threshold,
        total=total,
        secret_length=secret_length,
        commitments=tuple(commitments),
        shares=tuple(validated_shares),
        checksum=checksum,
    )


loads_split = parse_split


def serialize_verification(results: Iterable[VerificationResult]) -> str:
    """Serialize verification results to canonical JSON."""
    payload = {
        "version": VERSION,
        "results": [result.to_dict() for result in results],
    }
    return canonical_json(payload)
