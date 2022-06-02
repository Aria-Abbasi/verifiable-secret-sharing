"""Feldman verifiable secret sharing.

The dealer publishes commitments to the polynomial coefficients:

    C_k = g^{a_k} mod p            for k = 0 .. t-1

A share (x_i, y_i) is valid exactly when

    g^{y_i} == prod_{k=0}^{t-1} C_k^{x_i^k}   (mod p)

because y_i = sum_k a_k * x_i^k. Verification is public: it uses only the
commitments, the share index and the share value. The commitments reveal no
information about the coefficients beyond DLP-hard group elements, so an
honest-but-curious verifier learns nothing about the secret.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from .errors import (
    CommitmentMismatchError,
    FieldError,
    InvalidPayloadError,
    InvalidThresholdError,
    VerificationFailedError,
)
from .field import ct_eq, mod_pow, mod_pow_ct
from .groups import Group
from .types import Share, VerificationResult
from .validation import resolve_group, validate_shares

__all__ = [
    "batch_verify",
    "commit",
    "find_faulty_shares",
    "reconstruct_verified",
    "verify_share",
    "verify_shares",
]

RandBelow = Callable[[int], int]
MAX_COMMITMENTS = 255


def _validate_threshold_argument(threshold: int | None) -> None:
    if threshold is None:
        return
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not 1 <= threshold <= MAX_COMMITMENTS
    ):
        raise InvalidThresholdError(
            "threshold must be an integer between 1 and 255", details={"threshold": threshold}
        )


def validate_commitments(
    commitments: Sequence[int],
    group: Group,
    *,
    threshold: int | None = None,
) -> tuple[int, ...]:
    """Validate commitment cardinality, range and subgroup membership."""
    materialized = tuple(commitments)
    if not materialized:
        raise InvalidPayloadError("at least one commitment is required")
    if len(materialized) > MAX_COMMITMENTS:
        raise InvalidPayloadError(
            "too many commitments", details={"count": len(materialized), "maximum": MAX_COMMITMENTS}
        )
    if threshold is not None and len(materialized) != threshold:
        raise CommitmentMismatchError(
            "commitment count must equal the threshold",
            details={"commitments": len(materialized), "threshold": threshold},
        )
    for position, commitment in enumerate(materialized):
        if (
            not isinstance(commitment, int)
            or isinstance(commitment, bool)
            or not 1 <= commitment < group.p
        ):
            raise FieldError(
                "commitment must be an element of Z_p",
                details={"position": position, "group": group.name},
            )
        if not group.in_subgroup(commitment):
            raise FieldError(
                "commitment is not in the order-q subgroup",
                details={"position": position, "group": group.name},
            )
    return materialized


def commitment_exponents(indices: Sequence[int], count: int, group: Group) -> list[list[int]]:
    """Return the matrix of x_i^k exponents (mod q) used for verification."""
    matrix: list[list[int]] = []
    for index in indices:
        row = [pow(index, power, group.q) for power in range(count)]
        matrix.append(row)
    return matrix


def commit(coefficients: Sequence[int], group: Group | str | None = None) -> tuple[int, ...]:
    """Compute Feldman commitments C_k = g^{a_k} mod p for every coefficient."""
    resolved = resolve_group(group)
    materialized = tuple(coefficients)
    if not materialized:
        raise InvalidPayloadError("at least one coefficient is required")
    if len(materialized) > MAX_COMMITMENTS:
        raise InvalidPayloadError(
            "too many coefficients",
            details={"count": len(materialized), "maximum": MAX_COMMITMENTS},
        )
    commitments: list[int] = []
    for position, coefficient in enumerate(materialized):
        if (
            not isinstance(coefficient, int)
            or isinstance(coefficient, bool)
            or not 0 <= coefficient < resolved.q
        ):
            raise FieldError(
                "coefficient must be an element of Z_q",
                details={"position": position, "group": resolved.name},
            )
        commitments.append(pow(resolved.g, coefficient, resolved.p))
    return tuple(commitments)


def _verify_share_unchecked(
    share: Share, commitments: Sequence[int], group: Group
) -> VerificationResult:
    left = mod_pow_ct(group.g, share.value, group.p)
    right = 1
    for power, commitment in enumerate(commitments):
        exponent = pow(share.index, power, group.q)
        right = right * mod_pow(commitment, exponent, group.p) % group.p
    ok = ct_eq(left, right)
    return VerificationResult(
        index=share.index,
        ok=ok,
        reason=None if ok else "share_verification_failed",
    )


def verify_share(
    share: Share,
    commitments: Sequence[int],
    group: Group | str | None = None,
    *,
    threshold: int | None = None,
) -> VerificationResult:
    """Check g^{y_i} == prod_k C_k^{x_i^k} mod p for one share."""
    resolved = resolve_group(group)
    _validate_threshold_argument(threshold)
    validated_commitments = validate_commitments(commitments, resolved, threshold=threshold)
    validated_share = validate_shares([share], resolved)[0]
    return _verify_share_unchecked(validated_share, validated_commitments, resolved)


def verify_shares(
    shares: Iterable[Share],
    commitments: Sequence[int],
    group: Group | str | None = None,
    *,
    threshold: int | None = None,
) -> list[VerificationResult]:
    """Verify every share against the same commitments."""
    resolved = resolve_group(group)
    _validate_threshold_argument(threshold)
    validated_commitments = validate_commitments(commitments, resolved, threshold=threshold)
    validated_shares = validate_shares(shares, resolved)
    return [
        _verify_share_unchecked(share, validated_commitments, resolved)
        for share in validated_shares
    ]


def find_faulty_shares(
    shares: Iterable[Share],
    commitments: Sequence[int],
    group: Group | str | None = None,
    *,
    threshold: int | None = None,
) -> list[int]:
    """Return the sorted indices of shares that fail verification."""
    results = verify_shares(shares, commitments, group, threshold=threshold)
    return sorted(result.index for result in results if not result.ok)


def batch_verify(
    shares: Iterable[Share],
    commitments: Sequence[int],
    group: Group | str | None = None,
    *,
    randbelow: RandBelow | None = None,
) -> bool:
    """Verify all shares with two exponentiations using a random linear challenge.

    A random non-zero weight is drawn for every share; the pair of group elements
    g^{sum l_i y_i} and prod_k C_k^{sum_i l_i x_i^k} are compared. Any corrupted
    share passes the combined check with probability at most 1/q.
    """
    import secrets as _secrets

    resolved = resolve_group(group)
    validated_commitments = validate_commitments(commitments, resolved)
    validated_shares = validate_shares(shares, resolved)
    source: RandBelow = _secrets.randbelow if randbelow is None else randbelow
    weights = [source(resolved.q - 1) + 1 for _ in validated_shares]
    combined_share = 0
    combined_commitment_exponents = [0] * len(validated_commitments)
    for share, weight in zip(validated_shares, weights, strict=True):
        combined_share = (combined_share + weight * share.value) % resolved.q
        index_power = 1
        for power in range(len(validated_commitments)):
            combined_commitment_exponents[power] = (
                combined_commitment_exponents[power] + weight * index_power
            ) % resolved.q
            index_power = index_power * share.index % resolved.q
    left = mod_pow_ct(resolved.g, combined_share, resolved.p)
    right = 1
    for commitment, exponent in zip(
        validated_commitments, combined_commitment_exponents, strict=True
    ):
        right = right * mod_pow(commitment, exponent, resolved.p) % resolved.p
    return ct_eq(left, right)


def reconstruct_verified(
    shares: Iterable[Share],
    commitments: Sequence[int],
    group: Group | str | None = None,
    *,
    threshold: int,
    expected_length: int | None = None,
) -> bytes:
    """Reconstruct only after every supplied share passes Feldman verification."""
    resolved = resolve_group(group)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        raise InvalidThresholdError(
            "threshold must be a positive integer", details={"threshold": threshold}
        )
    validated_commitments = validate_commitments(commitments, resolved, threshold=threshold)
    validated_shares = validate_shares(shares, resolved, minimum=threshold)
    results = verify_shares(validated_shares, validated_commitments, resolved, threshold=threshold)
    faulty = sorted(result.index for result in results if not result.ok)
    if faulty:
        raise VerificationFailedError(
            "share verification failed; refusing to reconstruct",
            details={"faultyIndices": faulty},
        )
    from .shamir import combine_secret

    return combine_secret(
        validated_shares,
        resolved,
        minimum=threshold,
        expected_length=expected_length,
    )
