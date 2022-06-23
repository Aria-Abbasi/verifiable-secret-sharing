"""Shamir split/combine behaviour, edge cases and validation."""

from __future__ import annotations

import itertools

import pytest
from helpers import DEMO, RFC
from vss_core.errors import (
    DecodeError,
    DuplicateShareIndexError,
    FieldError,
    InsufficientSharesError,
    InvalidPayloadError,
    InvalidShareIndexError,
    InvalidThresholdError,
    InvalidTotalError,
    SecretTooLargeError,
    ShareOutOfRangeError,
    VssError,
)
from vss_core.groups import Group
from vss_core.shamir import (
    combine_int,
    combine_secret,
    decode_secret,
    encode_secret,
    interpolate_at,
    lagrange_coefficients,
    split_secret,
)
from vss_core.types import Share


def _split(secret: bytes = b"hello threshold", threshold: int = 3, total: int = 5) -> tuple:
    result = split_secret(secret, threshold, total, DEMO)
    return result, secret


def test_roundtrip_reconstructs_the_exact_secret() -> None:
    result, secret = _split()
    assert len(result.shares) == 5
    assert len(result.commitments) == 3
    assert combine_secret(result.shares[:3], DEMO) == secret
    assert combine_secret(result.shares[2:], DEMO) == secret


def test_every_threshold_subset_reconstructs() -> None:
    result, secret = _split(b"all subsets", 3, 6)
    for subset in itertools.combinations(result.shares, 3):
        assert combine_secret(list(subset), DEMO) == secret


def test_any_t_minus_one_shares_do_not_reconstruct() -> None:
    result, secret = _split(b"partial shares", 4, 6)
    for subset in itertools.combinations(result.shares, 3):
        assert combine_int(list(subset), DEMO) != encode_secret(secret, DEMO)
        try:
            recovered = combine_secret(list(subset), DEMO)
        except VssError:
            continue
        assert recovered != secret


def test_one_of_one_sharing() -> None:
    result = split_secret(b"solo", 1, 1, DEMO)
    assert result.shares[0].value == encode_secret(b"solo", DEMO)
    assert combine_secret(result.shares, DEMO) == b"solo"


def test_threshold_equal_to_total() -> None:
    result, secret = _split(b"all required", 5, 5)
    assert combine_secret(result.shares, DEMO) == secret


def test_empty_secret_roundtrip() -> None:
    result = split_secret(b"", 2, 3, DEMO)
    assert combine_secret(result.shares[:2], DEMO) == b""
    assert result.secret_length == 0


def test_binary_secret_with_leading_zero_bytes() -> None:
    secret = bytes([0, 0, 1, 2, 255, 0, 9])
    result = split_secret(secret, 2, 3, DEMO)
    assert combine_secret(result.shares[:2], DEMO) == secret


def test_utf8_secret_roundtrip() -> None:
    secret = "caf\u00e9 \u2713 threshold".encode()
    result = split_secret(secret, 3, 5, DEMO)
    assert combine_secret(result.shares[1:4], DEMO) == secret


def test_maximum_secret_size_roundtrip() -> None:
    secret = bytes(range(DEMO.max_secret_bytes))
    result = split_secret(secret, 3, 5, DEMO)
    assert combine_secret(result.shares[:3], DEMO) == secret
    assert encode_secret(secret, DEMO) < DEMO.q


def test_secret_too_large_is_rejected() -> None:
    with pytest.raises(SecretTooLargeError) as excinfo:
        split_secret(b"x" * (DEMO.max_secret_bytes + 1), 2, 3, DEMO)
    assert excinfo.value.details["maximum"] == DEMO.max_secret_bytes


def test_parameter_validation() -> None:
    with pytest.raises(InvalidThresholdError):
        split_secret(b"x", 0, 3, DEMO)
    with pytest.raises(InvalidThresholdError):
        split_secret(b"x", 4, 3, DEMO)
    with pytest.raises(InvalidTotalError):
        split_secret(b"x", 1, 0, DEMO)
    with pytest.raises(InvalidTotalError):
        split_secret(b"x", 1, 256, DEMO)
    with pytest.raises(InvalidThresholdError):
        split_secret(b"x", True, 3, DEMO)  # type: ignore[arg-type]
    with pytest.raises(InvalidPayloadError):
        split_secret("not bytes", 2, 3, DEMO)  # type: ignore[arg-type]


def test_explicit_coefficients_are_honoured() -> None:
    secret = b"coefficients"
    encoded = encode_secret(secret, DEMO)
    coefficients = (encoded, 2, 3, 4)
    result = split_secret(secret, 4, 5, DEMO, coefficients=coefficients)
    assert result.shares[0].value == (encoded + 2 + 3 + 4) % DEMO.q
    assert result.commitments[0] == pow(DEMO.g, encoded, DEMO.p)
    assert combine_secret(result.shares[:4], DEMO) == secret


def test_explicit_coefficient_validation() -> None:
    secret = b"coefficients"
    encoded = encode_secret(secret, DEMO)
    with pytest.raises(InvalidThresholdError):
        split_secret(secret, 3, 5, DEMO, coefficients=(encoded, 2))
    with pytest.raises(FieldError):
        split_secret(secret, 2, 5, DEMO, coefficients=(encoded + 1, 2))
    with pytest.raises(FieldError):
        split_secret(secret, 2, 5, DEMO, coefficients=(encoded, DEMO.q))
    with pytest.raises(FieldError):
        split_secret(secret, 2, 5, DEMO, coefficients=(encoded, -1))


def test_secret_encoding_is_self_describing() -> None:
    for secret in (b"", b"a", b"\x00\x00abc", bytes([255, 0, 255])):
        encoded = encode_secret(secret, DEMO)
        assert encoded < DEMO.q
        assert decode_secret(encoded, DEMO) == secret


def test_decode_errors() -> None:
    with pytest.raises(DecodeError):
        decode_secret(0, DEMO)
    with pytest.raises(DecodeError):
        decode_secret(5, DEMO)
    with pytest.raises(DecodeError):
        decode_secret(DEMO.q, DEMO)
    with pytest.raises(DecodeError):
        decode_secret(-1, DEMO)
    header_only = int.from_bytes((5).to_bytes(4, "big"), "big")
    with pytest.raises(DecodeError):
        decode_secret(header_only, DEMO)
    declared_five = int.from_bytes((5 | 0x80000000).to_bytes(4, "big") + b"abc", "big")
    with pytest.raises(DecodeError):
        decode_secret(declared_five, DEMO)
    encoded = encode_secret(b"length", DEMO)
    with pytest.raises(DecodeError):
        decode_secret(encoded, DEMO, expected_length=99)


def test_combine_validation() -> None:
    result = split_secret(b"validation", 3, 5, DEMO)
    with pytest.raises(InsufficientSharesError):
        combine_int([], DEMO)
    with pytest.raises(InsufficientSharesError):
        combine_int(result.shares[:2], DEMO, minimum=3)
    with pytest.raises(DuplicateShareIndexError):
        combine_int([result.shares[0], Share(1, result.shares[1].value)], DEMO)
    with pytest.raises(InvalidShareIndexError):
        combine_int([Share(0, 1)], DEMO)
    with pytest.raises(InvalidShareIndexError):
        combine_int([Share(256, 1)], DEMO)
    with pytest.raises(ShareOutOfRangeError):
        combine_int([Share(1, DEMO.q)], DEMO)
    with pytest.raises(ShareOutOfRangeError):
        combine_int([Share(1, -1)], DEMO)
    with pytest.raises(InvalidPayloadError):
        combine_int([{"index": 1, "value": 2}], DEMO)  # type: ignore[list-item]


def test_group_resolution_validation() -> None:
    result = split_secret(b"groups", 2, 3, DEMO)
    assert combine_secret(result.shares[:2], "demo-256") == b"groups"
    canonical = DEMO
    forged = Group(
        name="demo-256",
        p=canonical.p + 2,
        q=canonical.q,
        g=canonical.g,
        security_bits=0,
        production=False,
        description="forged",
    )
    with pytest.raises(FieldError):
        combine_int(result.shares[:2], forged)
    with pytest.raises(FieldError):
        split_secret(b"x", 2, 3, 123)  # type: ignore[arg-type]


def test_production_group_roundtrip() -> None:
    secret = b"RFC 3526 interop"
    result = split_secret(secret, 2, 3, RFC)
    assert combine_secret(result.shares[:2], RFC) == secret
    assert all(1 <= commitment < RFC.p for commitment in result.commitments)


def test_lagrange_coefficients_sum_to_one() -> None:
    indices = [1, 2, 3, 7, 11]
    coefficients = lagrange_coefficients(indices, DEMO.q)
    assert len(coefficients) == len(indices)
    assert sum(coefficients) % DEMO.q == 1
    with pytest.raises(DuplicateShareIndexError):
        lagrange_coefficients([1, 1], DEMO.q)


def test_interpolate_at_arbitrary_points() -> None:
    result = split_secret(b"interpolate", 3, 5, DEMO)
    assert interpolate_at(result.shares[:3], 0, DEMO) == encode_secret(b"interpolate", DEMO)
    target = result.shares[3]
    assert interpolate_at(result.shares[:3], target.index, DEMO) == target.value
    with pytest.raises(FieldError):
        interpolate_at(result.shares[:3], -1, DEMO)
    with pytest.raises(DuplicateShareIndexError):
        interpolate_at([result.shares[0], Share(result.shares[0].index, 0)], 0, DEMO)


def test_mixed_shares_do_not_produce_the_original_secret() -> None:
    first = split_secret(b"first secret", 3, 5, DEMO)
    second = split_secret(b"second secret", 3, 5, DEMO)
    mixed = [first.shares[0], second.shares[1], first.shares[2]]
    assert combine_int(mixed, DEMO) != encode_secret(b"first secret", DEMO)
    try:
        recovered = combine_secret(mixed, DEMO)
    except VssError:
        return
    assert recovered not in (b"first secret", b"second secret")
