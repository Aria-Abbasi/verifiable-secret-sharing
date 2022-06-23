"""Feldman commitment and share-verification tests."""

from __future__ import annotations

import pytest
from helpers import DEMO, flip_share
from vss_core.errors import (
    CommitmentMismatchError,
    FieldError,
    InsufficientSharesError,
    InvalidPayloadError,
    InvalidThresholdError,
    ShareOutOfRangeError,
    VerificationFailedError,
)
from vss_core.feldman import (
    batch_verify,
    commit,
    find_faulty_shares,
    reconstruct_verified,
    validate_commitments,
    verify_share,
    verify_shares,
)
from vss_core.field import PrimeField
from vss_core.groups import get_group
from vss_core.polynomial import evaluate
from vss_core.shamir import encode_secret, split_secret
from vss_core.types import Share


def _check_vector() -> tuple:
    secret = b"feldman check"
    coefficients = (encode_secret(secret, DEMO), 7, 11)
    result = split_secret(secret, 3, 5, DEMO, coefficients=coefficients)
    return result, coefficients


def test_commitments_match_known_vectors(interop: dict) -> None:
    for vector in interop["vectors"]["commitments"]:
        group = get_group(vector["group"])
        coefficients = tuple(int(value) for value in vector["coefficients"])
        commitments = commit(coefficients, group)
        assert [str(commitment) for commitment in commitments] == vector["commitments"]


def test_commitment_formula_by_hand() -> None:
    result, coefficients = _check_vector()
    for position, coefficient in enumerate(coefficients):
        assert result.commitments[position] == pow(DEMO.g, coefficient, DEMO.p)


def test_verification_formula_by_hand() -> None:
    result, coefficients = _check_vector()
    field = PrimeField(DEMO.q)
    index = 3
    value = evaluate(coefficients, index, field)
    left = pow(DEMO.g, value, DEMO.p)
    right = 1
    for power, commitment in enumerate(result.commitments):
        right = right * pow(commitment, pow(index, power, DEMO.q), DEMO.p) % DEMO.p
    assert left == right
    assert verify_share(Share(index, value), result.commitments, DEMO, threshold=3).ok is True


def test_honest_shares_verify() -> None:
    result, _ = _check_vector()
    for share in result.shares:
        assert verify_share(share, result.commitments, DEMO).ok is True
    results = verify_shares(result.shares, result.commitments, DEMO, threshold=3)
    assert all(entry.ok for entry in results)
    assert [entry.index for entry in results] == [1, 2, 3, 4, 5]


def test_single_bit_flips_are_rejected() -> None:
    result, _ = _check_vector()
    for bit in (0, 1, 7, 64, 200):
        corrupted = flip_share(result.shares[1], bit)
        outcome = verify_share(corrupted, result.commitments, DEMO, threshold=3)
        assert outcome.ok is False
        assert outcome.reason == "share_verification_failed"


def test_wrong_index_is_rejected() -> None:
    result, _ = _check_vector()
    mislabelled = Share(2, result.shares[0].value)
    assert verify_share(mislabelled, result.commitments, DEMO, threshold=3).ok is False


def test_tampered_commitment_is_rejected() -> None:
    result, coefficients = _check_vector()
    tampered = commit((coefficients[0], coefficients[1], coefficients[2] + 1), DEMO)
    assert [verify_share(share, tampered, DEMO).ok for share in result.shares] == [False] * 5


def test_find_faulty_shares_identifies_indices() -> None:
    result, _ = _check_vector()
    corrupted = [
        result.shares[0],
        flip_share(result.shares[1]),
        result.shares[2],
        flip_share(result.shares[3]),
    ]
    assert find_faulty_shares(corrupted, result.commitments, DEMO, threshold=3) == [2, 4]


def test_commitment_validation() -> None:
    result, _ = _check_vector()
    with pytest.raises(InvalidPayloadError):
        validate_commitments([], DEMO)
    with pytest.raises(InvalidPayloadError):
        validate_commitments([1] * 256, DEMO)
    with pytest.raises(CommitmentMismatchError):
        validate_commitments(result.commitments, DEMO, threshold=2)
    with pytest.raises(FieldError):
        validate_commitments([0], DEMO)
    with pytest.raises(FieldError):
        validate_commitments([DEMO.p], DEMO)
    with pytest.raises(FieldError):
        validate_commitments([DEMO.p - 1], DEMO)
    with pytest.raises(InvalidPayloadError):
        commit((), DEMO)
    with pytest.raises(FieldError):
        commit((DEMO.q,), DEMO)
    with pytest.raises(FieldError):
        commit((-1,), DEMO)
    with pytest.raises(InvalidPayloadError):
        commit([1] * 256, DEMO)


def test_threshold_argument_validation() -> None:
    result, _ = _check_vector()
    with pytest.raises(CommitmentMismatchError):
        verify_share(result.shares[0], result.commitments, DEMO, threshold=2)
    with pytest.raises(CommitmentMismatchError):
        verify_shares(result.shares, result.commitments, DEMO, threshold=2)
    with pytest.raises(InvalidThresholdError):
        verify_share(result.shares[0], result.commitments, DEMO, threshold=0)


def test_share_out_of_range_is_rejected() -> None:
    result, _ = _check_vector()
    with pytest.raises(ShareOutOfRangeError):
        verify_share(Share(1, DEMO.q), result.commitments, DEMO)
    with pytest.raises(ShareOutOfRangeError):
        verify_shares([Share(1, -1)], result.commitments, DEMO)


def test_batch_verification() -> None:
    result, _ = _check_vector()
    assert batch_verify(result.shares, result.commitments, DEMO, randbelow=lambda limit: 3) is True
    corrupted = [result.shares[0], flip_share(result.shares[2]), result.shares[3]]
    assert batch_verify(corrupted, result.commitments, DEMO, randbelow=lambda limit: 5) is False
    with pytest.raises(InsufficientSharesError):
        batch_verify([], result.commitments, DEMO)


def test_reconstruct_verified_success() -> None:
    result, _ = _check_vector()
    assert (
        reconstruct_verified(result.shares[:3], result.commitments, DEMO, threshold=3)
        == b"feldman check"
    )
    assert (
        reconstruct_verified(result.shares, result.commitments, DEMO, threshold=3)
        == b"feldman check"
    )


def test_reconstruct_verified_refuses_corrupted_shares() -> None:
    result, _ = _check_vector()
    corrupted = [result.shares[0], flip_share(result.shares[1]), result.shares[2]]
    with pytest.raises(VerificationFailedError) as excinfo:
        reconstruct_verified(corrupted, result.commitments, DEMO, threshold=3)
    assert excinfo.value.details["faultyIndices"] == [2]


def test_reconstruct_verified_requires_threshold() -> None:
    result, _ = _check_vector()
    with pytest.raises(InvalidThresholdError):
        reconstruct_verified(result.shares[:3], result.commitments, DEMO, threshold=0)
    from vss_core.errors import InsufficientSharesError

    with pytest.raises(InsufficientSharesError):
        reconstruct_verified(result.shares[:2], result.commitments, DEMO, threshold=3)


def test_reconstruct_verified_rejects_wrong_commitment_count() -> None:
    result, _ = _check_vector()
    with pytest.raises(CommitmentMismatchError):
        reconstruct_verified(result.shares[:3], result.commitments[:2], DEMO, threshold=3)
