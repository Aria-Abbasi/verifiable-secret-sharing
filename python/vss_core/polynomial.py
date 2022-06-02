"""Polynomial generation and evaluation over a prime field."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .errors import FieldError, InvalidThresholdError
from .field import PrimeField

__all__ = ["Polynomial", "build_polynomial", "evaluate", "random_coefficients"]

RandBelow = Callable[[int], int]


@dataclass(frozen=True, slots=True)
class Polynomial:
    """Dense coefficient list, index 0 is the constant term."""

    coefficients: tuple[int, ...]

    def __post_init__(self) -> None:
        if not self.coefficients:
            raise FieldError("a polynomial needs at least one coefficient")
        for coefficient in self.coefficients:
            if not isinstance(coefficient, int) or isinstance(coefficient, bool) or coefficient < 0:
                raise FieldError("polynomial coefficients must be non-negative integers")

    @property
    def degree(self) -> int:
        return len(self.coefficients) - 1

    def evaluate(self, x: int, field: PrimeField) -> int:
        """Evaluate with Horner's method: ((a_d*x + a_{d-1})*x + ...) + a_0."""
        if not isinstance(x, int) or isinstance(x, bool):
            raise FieldError("evaluation point must be an integer")
        accumulator = 0
        for coefficient in reversed(self.coefficients):
            accumulator = (accumulator * field.normalize(x) + coefficient) % field.modulus
        return accumulator


def evaluate(coefficients: Sequence[int], x: int, field: PrimeField) -> int:
    """Functional wrapper around Polynomial.evaluate."""
    return Polynomial(tuple(coefficients)).evaluate(x, field)


def random_coefficients(
    secret: int,
    threshold: int,
    field: PrimeField,
    randbelow: RandBelow,
) -> tuple[int, ...]:
    """Build a_0 = secret plus threshold - 1 random non-zero coefficients."""
    if threshold < 1:
        raise InvalidThresholdError(
            "threshold must be at least 1", details={"threshold": threshold}
        )
    if not 0 <= secret < field.modulus:
        raise FieldError("secret does not fit in the field")
    coefficients = [secret]
    for _ in range(threshold - 1):
        coefficients.append(randbelow(field.modulus - 1) + 1)
    return tuple(coefficients)


def build_polynomial(coefficients: Sequence[int], field: PrimeField) -> Polynomial:
    """Validate and construct a polynomial whose coefficients are already reduced."""
    reduced = tuple(field.normalize(coefficient) for coefficient in coefficients)
    return Polynomial(reduced)
