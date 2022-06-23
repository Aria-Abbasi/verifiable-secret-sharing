"""Polynomial evaluation and coefficient generation tests."""

from __future__ import annotations

import pytest
from helpers import DEMO
from vss_core.errors import FieldError, InvalidThresholdError
from vss_core.field import PrimeField
from vss_core.polynomial import Polynomial, build_polynomial, evaluate, random_coefficients


def _naive(coefficients: list[int], x: int, modulus: int) -> int:
    total = 0
    for power, coefficient in enumerate(coefficients):
        total = (total + coefficient * pow(x, power, modulus)) % modulus
    return total


def test_horner_matches_naive_evaluation() -> None:
    field = PrimeField(97)
    coefficients = [1, 2, 3, 4]
    for x in range(0, 20):
        assert evaluate(coefficients, x, field) == _naive(coefficients, x, 97)
    assert evaluate([1, 2, 3], 2, field) == 17


def test_known_polynomial_vectors(interop: dict) -> None:
    for vector in interop["vectors"]["polynomial"]:
        field = PrimeField(int(interop["groups"][vector["group"]]["q"]))
        value = evaluate(
            [int(coefficient) for coefficient in vector["coefficients"]], int(vector["x"]), field
        )
        assert str(value) == vector["value"]


def test_polynomial_degree_and_coefficients() -> None:
    polynomial = Polynomial((5, 0, 7))
    assert polynomial.degree == 2
    assert polynomial.coefficients == (5, 0, 7)
    assert polynomial.evaluate(3, PrimeField(11)) == (5 + 0 * 3 + 7 * 9) % 11


def test_polynomial_validation() -> None:
    with pytest.raises(FieldError):
        Polynomial(())
    with pytest.raises(FieldError):
        Polynomial((1, -2))
    with pytest.raises(FieldError):
        Polynomial((1, True))  # type: ignore[arg-type]
    with pytest.raises(FieldError):
        Polynomial((1, 2)).evaluate(True, PrimeField(11))  # type: ignore[arg-type]


def test_random_coefficients_shape() -> None:
    field = PrimeField(DEMO.q)
    coefficients = random_coefficients(12345, 4, field, lambda limit: 0)
    assert coefficients[0] == 12345
    assert len(coefficients) == 4
    assert all(coefficient == 1 for coefficient in coefficients[1:])
    with pytest.raises(InvalidThresholdError):
        random_coefficients(1, 0, field, lambda limit: 0)
    with pytest.raises(FieldError):
        random_coefficients(DEMO.q, 2, field, lambda limit: 0)


def test_build_polynomial_reduces_coefficients() -> None:
    field = PrimeField(97)
    polynomial = build_polynomial([100, -1, 97], field)
    assert polynomial.coefficients == (3, 96, 0)
