"""Immutable value objects shared by the sharing and verification modules."""

from __future__ import annotations

from dataclasses import dataclass

from .groups import Group

__all__ = ["Share", "SplitResult", "VerificationResult"]


@dataclass(frozen=True, slots=True)
class Share:
    """A single Shamir share: y = f(index) mod q."""

    index: int
    value: int

    def to_dict(self) -> dict[str, object]:
        return {"index": self.index, "value": str(self.value)}


@dataclass(frozen=True, slots=True)
class SplitResult:
    """The complete output of a split: shares, commitments and public metadata."""

    group: Group
    threshold: int
    total: int
    secret_length: int
    commitments: tuple[int, ...]
    shares: tuple[Share, ...]
    checksum: str | None = None

    def share(self, index: int) -> Share:
        for candidate in self.shares:
            if candidate.index == index:
                return candidate
        raise KeyError(index)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Result of verifying one share against the Feldman commitments."""

    index: int
    ok: bool
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"index": self.index, "ok": self.ok, "reason": self.reason}
