"""Shamir (t, n) threshold secret sharing over a safe-prime group.

A random polynomial of degree t-1 is built over Z_q:

    f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}   with a_0 = secret

Share i is the pair (i, f(i) mod q). Any t shares interpolate f(0) = secret using
the Lagrange basis

    L_i(0) = prod_{j != i} x_j / (x_j - x_i)   (mod q)

and fewer than t shares leave a_0 uniformly distributed, so nothing about the
secret is revealed. Secrets are length-prefixed before being mapped into Z_q so
that arbitrary byte strings (including empty ones) round-trip exactly.
"""

from __future__ import annotations

import secrets as _secrets
from collections.abc import Callable, Iterable, Sequence

from .errors import (
    DecodeError,
    DuplicateShareIndexError,
    FieldError,
    InvalidPayloadError,
    InvalidThresholdError,
    InvalidTotalError,
    SecretTooLargeError,
)
from .feldman import commit
from .field import PrimeField, mod_inverse
from .groups import Group
from .polynomial import Polynomial, random_coefficients
from .types import Share, SplitResult
from .validation import MAX_SHARE_INDEX, resolve_group, validate_shares

__all__ = [
    "MAX_SHARE_INDEX",
    "combine_int",
    "combine_secret",
    "decode_secret",
    "encode_secret",
    "interpolate_at",
    "lagrange_coefficients",
    "resolve_group",
    "split_secret",
    "validate_shares",
]

LENGTH_PREFIX_BYTES = 4
LENGTH_SENTINEL = 0x80000000
RandBelow = Callable[[int], int]


def _validate_parameters(threshold: int, total: int) -> None:
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not 1 <= threshold <= MAX_SHARE_INDEX
    ):
        raise InvalidThresholdError(
            "threshold must be an integer between 1 and 255", details={"threshold": threshold}
        )
    if not isinstance(total, int) or isinstance(total, bool) or not 1 <= total <= MAX_SHARE_INDEX:
        raise InvalidTotalError(
            "total must be an integer between 1 and 255", details={"total": total}
        )
    if threshold > total:
        raise InvalidThresholdError(
            "threshold must not exceed total",
            details={"threshold": threshold, "total": total},
        )


def encode_secret(secret: bytes | bytearray, group: Group) -> int:
    """Map a byte string to a Z_q element as int(4-byte length || secret)."""
    if not isinstance(secret, (bytes, bytearray)):
        raise InvalidPayloadError("secret must be bytes")
    raw = bytes(secret)
    if len(raw) > group.max_secret_bytes:
        raise SecretTooLargeError(
            "secret does not fit in one field element for this group",
            details={"length": len(raw), "maximum": group.max_secret_bytes, "group": group.name},
        )
    # The high bit of the 4-byte length prefix is always set so that the encoded
    # integer has exactly 4 + len(secret) bytes. Without the sentinel, leading
    # zero bytes of the prefix would disappear inside the integer and the
    # reconstructed width would be ambiguous.
    header = (len(raw) | LENGTH_SENTINEL).to_bytes(LENGTH_PREFIX_BYTES, "big")
    return int.from_bytes(header + raw, "big")


def decode_secret(value: int, group: Group, expected_length: int | None = None) -> bytes:
    """Inverse of encode_secret; raises DecodeError when the prefix is inconsistent."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < group.q:
        raise DecodeError("field element out of range", details={"group": group.name})
    width = (value.bit_length() + 7) // 8
    if width < LENGTH_PREFIX_BYTES:
        raise DecodeError("reconstructed value is shorter than the length prefix")
    encoded = value.to_bytes(width, "big")
    header = int.from_bytes(encoded[:LENGTH_PREFIX_BYTES], "big")
    if not header & LENGTH_SENTINEL:
        raise DecodeError("length prefix sentinel bit is missing")
    length = header & ~LENGTH_SENTINEL
    body = encoded[LENGTH_PREFIX_BYTES:]
    if length != len(body):
        raise DecodeError(
            "length prefix does not match the reconstructed payload",
            details={"declared": length, "actual": len(body)},
        )
    if expected_length is not None and length != expected_length:
        raise DecodeError(
            "reconstructed secret length differs from the expected length",
            details={"declared": length, "expected": expected_length},
        )
    return body


def split_secret(
    secret: bytes | bytearray,
    threshold: int,
    total: int,
    group: Group | str | None = None,
    *,
    coefficients: Sequence[int] | None = None,
    randbelow: RandBelow | None = None,
) -> SplitResult:
    """Split secret into total shares with reconstruction threshold.

    coefficients may be supplied for reproducible ceremonies and known-answer
    vectors; it must have exactly threshold entries and match the encoded secret.
    """
    _validate_parameters(threshold, total)
    resolved = resolve_group(group)
    field = PrimeField(resolved.q)
    secret_value = encode_secret(secret, resolved)
    if coefficients is None:
        source: RandBelow = _secrets.randbelow if randbelow is None else randbelow
        coefficients_tuple = random_coefficients(secret_value, threshold, field, source)
    else:
        coefficients_tuple = tuple(coefficients)
        if len(coefficients_tuple) != threshold:
            raise InvalidThresholdError(
                "coefficient count must equal the threshold",
                details={"coefficients": len(coefficients_tuple), "threshold": threshold},
            )
        for coefficient in coefficients_tuple:
            if (
                not isinstance(coefficient, int)
                or isinstance(coefficient, bool)
                or not 0 <= coefficient < resolved.q
            ):
                raise FieldError("coefficient must be an element of Z_q")
        if coefficients_tuple[0] != secret_value:
            raise FieldError(
                "first coefficient must equal the encoded secret",
                details={"group": resolved.name},
            )
    polynomial = Polynomial(coefficients_tuple)
    shares = tuple(
        Share(index=index, value=polynomial.evaluate(index, field)) for index in range(1, total + 1)
    )
    commitments = commit(coefficients_tuple, resolved)
    return SplitResult(
        group=resolved,
        threshold=threshold,
        total=total,
        secret_length=len(secret),
        commitments=commitments,
        shares=shares,
    )


def lagrange_coefficients(indices: Sequence[int], modulus: int) -> tuple[int, ...]:
    """Return the Lagrange basis coefficients evaluated at x = 0."""
    if len(indices) != len(set(indices)):
        raise DuplicateShareIndexError("duplicate share index", details={"indices": list(indices)})
    coefficients: list[int] = []
    for index in indices:
        numerator = 1
        denominator = 1
        for other in indices:
            if other == index:
                continue
            numerator = numerator * (other % modulus) % modulus
            difference = (other - index) % modulus
            if difference == 0:
                raise FieldError("interpolation points must be distinct")
            denominator = denominator * difference % modulus
        coefficients.append(numerator * mod_inverse(denominator, modulus) % modulus)
    return tuple(coefficients)


def combine_int(
    shares: Iterable[Share],
    group: Group | str | None = None,
    *,
    minimum: int = 1,
) -> int:
    """Interpolate the constant term of the sharing polynomial from shares."""
    resolved = resolve_group(group)
    validated = validate_shares(shares, resolved, minimum=minimum)
    indices = [share.index for share in validated]
    basis = lagrange_coefficients(indices, resolved.q)
    accumulator = 0
    for coefficient, share in zip(basis, validated, strict=True):
        accumulator = (accumulator + coefficient * share.value) % resolved.q
    return accumulator


def combine_secret(
    shares: Iterable[Share],
    group: Group | str | None = None,
    *,
    minimum: int = 1,
    expected_length: int | None = None,
) -> bytes:
    """Reconstruct the secret bytes from shares (at least minimum of them)."""
    resolved = resolve_group(group)
    value = combine_int(shares, resolved, minimum=minimum)
    return decode_secret(value, resolved, expected_length)


def interpolate_at(
    shares: Iterable[Share],
    x: int,
    group: Group | str | None = None,
) -> int:
    """Evaluate the unique polynomial through shares at an arbitrary point."""
    resolved = resolve_group(group)
    if not isinstance(x, int) or isinstance(x, bool) or x < 0:
        raise FieldError("evaluation point must be a non-negative integer")
    validated = validate_shares(shares, resolved)
    accumulator = 0
    for share in validated:
        numerator = 1
        denominator = 1
        for other in validated:
            if other.index == share.index:
                continue
            numerator = numerator * ((x - other.index) % resolved.q) % resolved.q
            denominator = denominator * ((share.index - other.index) % resolved.q) % resolved.q
        weight = numerator * mod_inverse(denominator, resolved.q) % resolved.q
        accumulator = (accumulator + weight * share.value) % resolved.q
    return accumulator
