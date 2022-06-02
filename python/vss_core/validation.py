"""Shared validation helpers for shares and group selection."""

from __future__ import annotations

from collections.abc import Iterable

from .errors import (
    DuplicateShareIndexError,
    FieldError,
    InsufficientSharesError,
    InvalidPayloadError,
    InvalidShareIndexError,
    ShareOutOfRangeError,
)
from .groups import Group, get_group
from .types import Share

__all__ = ["MAX_SHARE_INDEX", "resolve_group", "validate_shares"]

MAX_SHARE_INDEX = 255


def resolve_group(group: Group | str | None) -> Group:
    """Return the registered group matching group, rejecting unregistered tuples."""
    if group is None or isinstance(group, str):
        return get_group(group)
    if isinstance(group, Group):
        canonical = get_group(group.name)
        if canonical != group:
            raise FieldError(
                "group parameters do not match the registered group",
                details={"group": group.name},
            )
        return canonical
    raise FieldError("group must be a registered group name or Group instance")


def validate_shares(
    shares: Iterable[Share],
    group: Group,
    *,
    minimum: int = 1,
) -> tuple[Share, ...]:
    """Validate index uniqueness, ranges and cardinality for a set of shares."""
    materialized = tuple(shares)
    if not materialized:
        raise InsufficientSharesError(
            "at least one share is required", details={"minimum": minimum}
        )
    if len(materialized) < minimum:
        raise InsufficientSharesError(
            "not enough shares to reconstruct the secret",
            details={"provided": len(materialized), "required": minimum},
        )
    seen: set[int] = set()
    for share in materialized:
        if not isinstance(share, Share):
            raise InvalidPayloadError("shares must be Share instances")
        index = share.index
        if (
            not isinstance(index, int)
            or isinstance(index, bool)
            or not 1 <= index <= MAX_SHARE_INDEX
        ):
            raise InvalidShareIndexError(
                "share index must be an integer between 1 and 255", details={"index": index}
            )
        if index in seen:
            raise DuplicateShareIndexError("duplicate share index", details={"index": index})
        seen.add(index)
        if (
            not isinstance(share.value, int)
            or isinstance(share.value, bool)
            or not 0 <= share.value < group.q
        ):
            raise ShareOutOfRangeError(
                "share value must be an element of Z_q",
                details={"index": index, "group": group.name},
            )
    return materialized
