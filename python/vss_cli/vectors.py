"""Deterministic known-answer vectors shared by the CLI, tests and fixtures.

Coefficients after a_0 are derived from SHA-256 in counter mode. They are not
secret (the label is public), but they make ceremonies reproducible across
languages, which is exactly what interoperability fixtures need.
"""

from __future__ import annotations

import hashlib

from vss_core.groups import Group
from vss_core.shamir import encode_secret, split_secret
from vss_core.types import SplitResult

DEFAULT_LABEL = "vss-known-answer-vector"


def derive_coefficients(
    secret: bytes,
    threshold: int,
    group: Group,
    label: str = DEFAULT_LABEL,
) -> tuple[int, ...]:
    """Return a_0 = encoded secret plus deterministic non-zero coefficients."""
    coefficients = [encode_secret(secret, group)]
    counter = 0
    while len(coefficients) < threshold:
        material = (
            label.encode("utf-8")
            + b"|"
            + len(coefficients).to_bytes(4, "big")
            + b"|"
            + counter.to_bytes(4, "big")
        )
        digest = hashlib.sha256(material).digest()
        candidate = int.from_bytes(digest, "big") % (group.q - 1) + 1
        coefficients.append(candidate)
        counter += 1
    return tuple(coefficients)


def known_answer_split(
    secret: bytes,
    threshold: int,
    total: int,
    group: Group,
    label: str = DEFAULT_LABEL,
) -> SplitResult:
    """Split secret with deterministic coefficients for reproducible vectors."""
    coefficients = derive_coefficients(secret, threshold, group, label)
    return split_secret(secret, threshold, total, group, coefficients=coefficients)
