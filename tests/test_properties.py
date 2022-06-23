"""Hypothesis property tests for the mandatory (t, n) scenarios."""

from __future__ import annotations

from helpers import DEMO
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from vss_core.errors import VssError
from vss_core.feldman import verify_share, verify_shares
from vss_core.shamir import combine_int, combine_secret, encode_secret, split_secret
from vss_core.types import Share

PROPERTY = settings(max_examples=40, deadline=None)


@PROPERTY
@given(
    threshold=st.integers(min_value=1, max_value=20),
    total=st.integers(min_value=1, max_value=20),
    secret=st.binary(min_size=0, max_size=20),
    rotation=st.integers(min_value=0, max_value=19),
)
def test_any_threshold_window_reconstructs(
    threshold: int, total: int, secret: bytes, rotation: int
) -> None:
    assume(threshold <= total)
    result = split_secret(secret, threshold, total, DEMO)
    offset = rotation % total
    window = (result.shares[offset:] + result.shares[:offset])[:threshold]
    assert len(window) == threshold
    assert combine_secret(window, DEMO, minimum=threshold) == secret


@PROPERTY
@given(
    threshold=st.integers(min_value=2, max_value=20),
    total=st.integers(min_value=2, max_value=20),
    secret=st.binary(min_size=1, max_size=20),
)
def test_threshold_minus_one_shares_are_not_enough(
    threshold: int, total: int, secret: bytes
) -> None:
    assume(threshold <= total)
    result = split_secret(secret, threshold, total, DEMO)
    partial = result.shares[: threshold - 1]
    assert combine_int(partial, DEMO) != encode_secret(secret, DEMO)
    try:
        recovered = combine_secret(partial, DEMO)
    except VssError:
        return
    assert recovered != secret


@PROPERTY
@given(
    threshold=st.integers(min_value=1, max_value=20),
    total=st.integers(min_value=1, max_value=20),
    bit=st.integers(min_value=0, max_value=200),
)
def test_verification_accepts_honest_and_rejects_corrupted(
    threshold: int, total: int, bit: int
) -> None:
    assume(threshold <= total)
    result = split_secret(b"verification property", threshold, total, DEMO)
    assert all(
        entry.ok
        for entry in verify_shares(result.shares, result.commitments, DEMO, threshold=threshold)
    )
    target = result.shares[0]
    corrupted = Share(index=target.index, value=target.value ^ (1 << bit))
    assert verify_share(corrupted, result.commitments, DEMO, threshold=threshold).ok is False


@PROPERTY
@given(
    threshold=st.integers(min_value=2, max_value=10),
    total=st.integers(min_value=2, max_value=10),
)
def test_commitment_count_matches_threshold(threshold: int, total: int) -> None:
    assume(threshold <= total)
    result = split_secret(b"commitments", threshold, total, DEMO)
    assert len(result.commitments) == threshold
    assert len(result.shares) == total
    assert len({share.index for share in result.shares}) == total
    assert all(0 <= share.value < DEMO.q for share in result.shares)
