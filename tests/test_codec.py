"""Canonical JSON serialization, checksums and strict payload validation."""

from __future__ import annotations

import copy
import json

import pytest
from helpers import DEMO
from vss_core.codec import (
    VERSION,
    canonical_json,
    canonical_json_bytes,
    compute_checksum,
    parse_split,
    serialize_split,
    serialize_verification,
    split_body,
)
from vss_core.errors import (
    ChecksumMismatchError,
    DuplicateShareIndexError,
    FieldError,
    InvalidPayloadError,
    UnknownFieldError,
    UnknownGroupError,
    UnsupportedVersionError,
)
from vss_core.feldman import verify_shares
from vss_core.shamir import split_secret


def _payload() -> dict:
    result = split_secret(b"codec payload", 3, 5, DEMO)
    return json.loads(serialize_split(result))


def _resigned(payload: dict, mutate) -> dict:
    clone = copy.deepcopy(payload)
    mutate(clone)
    clone.pop("checksum", None)
    clone["checksum"] = compute_checksum(clone)
    return clone


def test_canonical_json_is_sorted_and_compact() -> None:
    assert canonical_json({"b": 1, "a": [2, 3], "nested": {"z": "0", "a": "x"}}) == (
        '{"a":[2,3],"b":1,"nested":{"a":"x","z":"0"}}'
    )
    assert canonical_json_bytes({"b": 1}) == b'{"b":1}'
    assert canonical_json("caf\u00e9") == '"caf\u00e9"'
    assert canonical_json([1, "two", True, None]) == '[1,"two",true,null]'
    with pytest.raises(ValueError):
        canonical_json({"bad": float("nan")})


def test_canonical_vectors_match_the_fixture(interop: dict) -> None:
    for vector in interop["canonical"]:
        assert canonical_json(vector["object"]) == vector["json"]


def test_serialize_parse_roundtrip() -> None:
    result = split_secret(b"roundtrip", 2, 4, DEMO)
    wire = serialize_split(result)
    parsed = parse_split(wire)
    assert parsed.group.name == DEMO.name
    assert parsed.threshold == 2
    assert parsed.total == 4
    assert parsed.secret_length == len(b"roundtrip")
    assert [share.index for share in parsed.shares] == [1, 2, 3, 4]
    assert parsed.commitments == result.commitments
    assert parsed.checksum is not None
    assert len(parsed.checksum) == 64
    assert serialize_split(parsed) == wire
    assert parse_split(wire.encode("utf-8")).checksum == parsed.checksum
    assert parse_split(json.loads(wire)).checksum == parsed.checksum


def test_split_body_shape() -> None:
    result = split_secret(b"body", 2, 3, DEMO)
    body = split_body(result)
    assert set(body) == {
        "version",
        "group",
        "threshold",
        "total",
        "secretLength",
        "commitments",
        "shares",
    }
    assert body["version"] == VERSION
    assert all(isinstance(commitment, str) for commitment in body["commitments"])
    assert all(isinstance(share["value"], str) for share in body["shares"])


def test_checksum_detects_tampering() -> None:
    payload = _payload()
    payload["shares"][0]["value"] = str(int(payload["shares"][0]["value"]) + 1)
    with pytest.raises(ChecksumMismatchError) as excinfo:
        parse_split(payload)
    assert "expected" in excinfo.value.details


def test_unknown_fields_are_rejected() -> None:
    payload = _payload()
    payload["unexpected"] = True
    with pytest.raises(UnknownFieldError):
        parse_split(payload)
    share_payload = _payload()
    share_payload["shares"][0]["note"] = "x"
    with pytest.raises(UnknownFieldError):
        parse_split(share_payload)


def test_missing_fields_are_rejected() -> None:
    payload = _payload()
    del payload["total"]
    with pytest.raises(InvalidPayloadError):
        parse_split(payload)


def test_version_is_checked() -> None:
    payload = _payload()
    payload["version"] = 2
    with pytest.raises(UnsupportedVersionError) as excinfo:
        parse_split(payload)
    assert excinfo.value.details["supported"] == VERSION


def test_threshold_and_total_are_checked() -> None:
    payload = _payload()
    payload["threshold"] = 9
    payload["total"] = 5
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(payload, lambda document: None))
    mismatched = _payload()
    mismatched["threshold"] = 2
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(mismatched, lambda document: None))


def test_commitment_count_must_match_threshold() -> None:
    payload = _payload()
    payload["commitments"] = payload["commitments"][:2]
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(payload, lambda document: None))


def test_decimal_strings_are_canonical() -> None:
    payload = _payload()
    payload["commitments"][0] = "0x10"
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(payload, lambda document: None))
    leading_zero = _payload()
    leading_zero["commitments"][0] = "01"
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(leading_zero, lambda document: None))
    share_zero = _payload()
    share_zero["shares"][0]["value"] = "007"
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(share_zero, lambda document: None))


def test_commitment_range_and_subgroup_are_checked() -> None:
    zero = _payload()
    zero["commitments"][0] = "0"
    with pytest.raises(FieldError):
        parse_split(_resigned(zero, lambda document: None))
    outside = _payload()
    outside["commitments"][0] = str(DEMO.p - 1)
    with pytest.raises(FieldError):
        parse_split(_resigned(outside, lambda document: None))


def test_share_values_are_range_checked() -> None:
    payload = _payload()
    payload["shares"][0]["value"] = str(DEMO.q)
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(payload, lambda document: None))


def test_share_indices_are_validated() -> None:
    duplicate = _payload()
    duplicate["shares"][1]["index"] = 1
    with pytest.raises(DuplicateShareIndexError):
        parse_split(_resigned(duplicate, lambda document: None))
    skipped = _payload()
    skipped["shares"][0]["index"] = 6
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(skipped, lambda document: None))
    count = _payload()
    count["shares"] = count["shares"][:4]
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(count, lambda document: None))


def test_unknown_group_is_rejected() -> None:
    payload = _payload()
    payload["group"] = "nope"
    with pytest.raises(UnknownGroupError):
        parse_split(_resigned(payload, lambda document: None))


def test_secret_length_is_bounded() -> None:
    payload = _payload()
    payload["secretLength"] = DEMO.max_secret_bytes + 1
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(payload, lambda document: None))


def test_checksum_format_is_enforced() -> None:
    payload = _payload()
    payload["checksum"] = payload["checksum"].upper()
    with pytest.raises(InvalidPayloadError):
        parse_split(payload)
    shortened = _payload()
    shortened["checksum"] = "abc"
    with pytest.raises(InvalidPayloadError):
        parse_split(shortened)


def test_oversized_decimal_strings_raise_typed_errors() -> None:
    oversized = "9" * 5000
    commitment_payload = _payload()
    commitment_payload["commitments"][0] = oversized
    with pytest.raises(InvalidPayloadError) as commitment_error:
        parse_split(_resigned(commitment_payload, lambda document: None))
    assert commitment_error.value.code == "invalid_payload"

    share_payload = _payload()
    share_payload["shares"][0]["value"] = oversized
    with pytest.raises(InvalidPayloadError) as share_error:
        parse_split(_resigned(share_payload, lambda document: None))
    assert share_error.value.code == "invalid_payload"

    huge_number_document = '{"version":1,"threshold":' + oversized + "}"
    with pytest.raises(InvalidPayloadError) as number_error:
        parse_split(huge_number_document)
    assert number_error.value.code == "invalid_payload"

    just_over = "9" * 701
    boundary_payload = _payload()
    boundary_payload["commitments"][0] = just_over
    with pytest.raises(InvalidPayloadError):
        parse_split(_resigned(boundary_payload, lambda document: None))


def test_malformed_inputs_are_rejected() -> None:
    for document in ("{", "[]", "null", "42", b"\xff\xfe"):
        with pytest.raises(InvalidPayloadError):
            parse_split(document)
    with pytest.raises(InvalidPayloadError):
        parse_split(None)  # type: ignore[arg-type]


def test_verification_serialization_is_canonical() -> None:
    result = split_secret(b"verification", 2, 3, DEMO)
    reports = verify_shares(result.shares, result.commitments, DEMO, threshold=2)
    wire = serialize_verification(reports)
    decoded = json.loads(wire)
    assert decoded["version"] == VERSION
    assert len(decoded["results"]) == 3
    assert all(entry["ok"] for entry in decoded["results"])
    assert wire == canonical_json(decoded)
