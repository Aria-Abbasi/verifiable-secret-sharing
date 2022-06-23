"""Known-answer and property tests for the modular arithmetic layer."""

from __future__ import annotations

import pytest
from helpers import DEMO
from vss_core.errors import FieldError
from vss_core.field import (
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


def test_extended_euclid_returns_bezout_coefficients() -> None:
    divisor, left, right = egcd(240, 46)
    assert divisor == 2
    assert 240 * left + 46 * right == divisor
    assert egcd(17, 0) == (17, 1, 0)
    assert egcd(0, 17) == (17, 0, 1)


def test_modular_inverse_known_answers(interop: dict) -> None:
    for vector in interop["vectors"]["modInverse"]:
        modulus = int(vector["modulus"])
        value = int(vector["value"])
        inverse = mod_inverse(value, modulus)
        assert str(inverse) == vector["inverse"]
        assert value * inverse % modulus == 1


def test_fermat_inverse_agrees_with_the_eea_inverse(interop: dict) -> None:
    for vector in interop["vectors"]["modInverse"]:
        modulus = int(vector["modulus"])
        value = int(vector["value"])
        assert mod_inverse_fermat(value, modulus) == mod_inverse(value, modulus)


def test_modular_inverse_rejects_invalid_inputs() -> None:
    with pytest.raises(FieldError):
        mod_inverse(0, 97)
    with pytest.raises(FieldError):
        mod_inverse(6, 9)
    with pytest.raises(FieldError):
        mod_inverse(1, 1)
    with pytest.raises(FieldError):
        mod_inverse(1, 0)
    with pytest.raises(FieldError):
        mod_inverse(True, 97)  # type: ignore[arg-type]
    with pytest.raises(FieldError):
        mod_inverse_fermat(0, 97)
    with pytest.raises(FieldError):
        mod_inverse_fermat(5, 2)


def test_modular_power_matches_vectors_and_builtin(interop: dict) -> None:
    for vector in interop["vectors"]["modPow"]:
        base = int(vector["base"])
        exponent = int(vector["exponent"])
        modulus = int(vector["modulus"])
        assert str(mod_pow(base, exponent, modulus)) == vector["result"]
        assert mod_pow(base, exponent, modulus) == pow(base, exponent, modulus)


def test_constant_time_power_matches_mod_pow(interop: dict) -> None:
    for vector in interop["vectors"]["modPow"]:
        base = int(vector["base"])
        exponent = int(vector["exponent"])
        modulus = int(vector["modulus"])
        assert mod_pow_ct(base, exponent, modulus) == mod_pow(base, exponent, modulus)
    for exponent in range(32):
        assert mod_pow_ct(7, exponent, 1000003) == pow(7, exponent, 1000003)
    assert mod_pow_ct(0, 0, 7) == 1
    assert mod_pow_ct(0, 5, 7) == 0


def test_power_argument_validation() -> None:
    with pytest.raises(FieldError):
        mod_pow(2, 3, 1)
    with pytest.raises(FieldError):
        mod_pow(2, -1, 7)
    with pytest.raises(FieldError):
        mod_pow_ct(2, -1, 7)
    with pytest.raises(FieldError):
        mod_pow_ct(2, 3, 1)


def test_constant_time_select_and_compare() -> None:
    assert ct_select(0, 11, 22) == 11
    assert ct_select(1, 11, 22) == 22
    assert ct_eq(123, 123) is True
    assert ct_eq(123, 124) is False
    assert ct_eq_bytes(b"abc", b"abc") is True
    assert ct_eq_bytes(b"abc", b"abd") is False
    assert ct_eq_bytes(b"abc", b"ab") is False
    assert ct_eq_bytes(b"", b"") is True
    with pytest.raises(FieldError):
        ct_select(2, 1, 2)
    with pytest.raises(FieldError):
        ct_eq(-1, 1)


def test_prime_field_arithmetic() -> None:
    field = PrimeField(97)
    assert field.normalize(-1) == 96
    assert field.add(90, 20) == 13
    assert field.sub(3, 5) == 95
    assert field.neg(5) == 92
    assert field.mul(10, 10) == 3
    assert field.square(10) == 3
    assert field.pow(2, 10) == 1024 % 97
    assert field.inverse(10) == mod_inverse(10, 97)
    assert field.div(10, 10) == 1
    assert field.is_valid(0) is True
    assert field.is_valid(96) is True
    assert field.is_valid(97) is False
    assert field.is_valid(True) is False
    with pytest.raises(FieldError):
        field.inverse(0)
    with pytest.raises(FieldError):
        PrimeField(2)
    with pytest.raises(FieldError):
        PrimeField(True)  # type: ignore[arg-type]


def test_miller_rabin_known_values() -> None:
    assert is_probable_prime(2) is True
    assert is_probable_prime(3) is True
    assert is_probable_prime(97) is True
    assert is_probable_prime(561) is False
    assert is_probable_prime(2047) is False
    assert is_probable_prime(2**61 - 1) is True
    assert is_probable_prime(1) is False
    assert is_probable_prime(0) is False
    assert is_probable_prime(-5) is False
    with pytest.raises(FieldError):
        is_probable_prime(True)  # type: ignore[arg-type]


def test_miller_rabin_is_deterministic() -> None:
    first = is_probable_prime(DEMO.p, rounds=8)
    second = is_probable_prime(DEMO.p, rounds=8)
    assert first is True
    assert second is True
