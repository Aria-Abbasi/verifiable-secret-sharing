"""Small helpers shared by the Python test modules."""

from __future__ import annotations

from vss_core import get_group
from vss_core.types import Share

DEMO = get_group("demo-256")
RFC = get_group("rfc3526-2048")


def flip_share(share: Share, bit: int = 0) -> Share:
    return Share(index=share.index, value=share.value ^ (1 << bit))


def decimal_strings(values: list[int] | tuple[int, ...]) -> list[str]:
    return [str(value) for value in values]
