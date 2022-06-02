"""verifiable-secret-sharing: Shamir sharing plus Feldman VSS.

Public surface:

    split_secret / combine_secret   Shamir (t, n) sharing of byte strings
    commit / verify_share(s)        Feldman commitments and share verification
    serialize_split / parse_split   canonical JSON wire format with checksum

Convenience aliases mirror the TypeScript SDK: split, combine, commit, verify,
parse and serialize.
"""

from __future__ import annotations

from .codec import (
    canonical_json,
    canonical_json_bytes,
    compute_checksum,
    dumps_split,
    loads_split,
    parse_split,
    serialize_split,
    serialize_verification,
    split_body,
)
from .errors import (
    ChecksumMismatchError,
    CommitmentMismatchError,
    DecodeError,
    DuplicateShareIndexError,
    FieldError,
    InsufficientSharesError,
    InvalidGroupError,
    InvalidPayloadError,
    InvalidShareIndexError,
    InvalidThresholdError,
    InvalidTotalError,
    NotFoundError,
    PayloadTooLargeError,
    SecretTooLargeError,
    ShareOutOfRangeError,
    UnknownFieldError,
    UnknownGroupError,
    UnsupportedVersionError,
    VerificationFailedError,
    VssError,
)
from .feldman import (
    batch_verify,
    commit,
    find_faulty_shares,
    reconstruct_verified,
    validate_commitments,
    verify_share,
    verify_shares,
)
from .field import (
    PrimeField,
    ct_eq,
    ct_eq_bytes,
    ct_select,
    egcd,
    is_probable_prime,
    mod_inverse,
    mod_inverse_fermat,
    mod_pow,
    mod_pow_ct,
)
from .groups import DEFAULT_GROUP_NAME, GROUP_NAMES, Group, get_group, list_groups
from .polynomial import Polynomial, build_polynomial, evaluate, random_coefficients
from .shamir import (
    combine_int,
    combine_secret,
    decode_secret,
    encode_secret,
    interpolate_at,
    lagrange_coefficients,
    split_secret,
    validate_shares,
)
from .types import Share, SplitResult, VerificationResult
from .validation import MAX_SHARE_INDEX, resolve_group

__version__ = "0.1.0"

# Symmetric aliases shared with the TypeScript package.
split = split_secret
combine = combine_secret
verify = verify_share
parse = parse_split
serialize = serialize_split

__all__ = [
    "DEFAULT_GROUP_NAME",
    "ChecksumMismatchError",
    "CommitmentMismatchError",
    "DecodeError",
    "DuplicateShareIndexError",
    "FieldError",
    "InsufficientSharesError",
    "InvalidGroupError",
    "InvalidPayloadError",
    "InvalidShareIndexError",
    "InvalidThresholdError",
    "InvalidTotalError",
    "NotFoundError",
    "PayloadTooLargeError",
    "SecretTooLargeError",
    "ShareOutOfRangeError",
    "UnknownFieldError",
    "UnknownGroupError",
    "UnsupportedVersionError",
    "VerificationFailedError",
    "GROUP_NAMES",
    "MAX_SHARE_INDEX",
    "Group",
    "Polynomial",
    "PrimeField",
    "Share",
    "SplitResult",
    "VerificationResult",
    "VssError",
    "__version__",
    "batch_verify",
    "build_polynomial",
    "canonical_json",
    "canonical_json_bytes",
    "combine",
    "combine_int",
    "combine_secret",
    "commit",
    "compute_checksum",
    "ct_eq",
    "ct_eq_bytes",
    "ct_select",
    "decode_secret",
    "dumps_split",
    "egcd",
    "encode_secret",
    "evaluate",
    "find_faulty_shares",
    "get_group",
    "interpolate_at",
    "is_probable_prime",
    "lagrange_coefficients",
    "list_groups",
    "loads_split",
    "mod_inverse",
    "mod_inverse_fermat",
    "mod_pow",
    "mod_pow_ct",
    "parse",
    "parse_split",
    "random_coefficients",
    "reconstruct_verified",
    "resolve_group",
    "serialize",
    "serialize_split",
    "serialize_verification",
    "split",
    "split_body",
    "split_secret",
    "validate_commitments",
    "validate_shares",
    "verify",
    "verify_share",
    "verify_shares",
]
# Error classes are re-exported for callers that catch precise failure modes.
from . import errors as errors  # noqa: E402  (kept last to document the public module)
