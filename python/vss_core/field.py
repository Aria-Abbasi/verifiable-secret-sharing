"""Arbitrary precision modular arithmetic used by the sharing schemes.

The module deliberately uses only the Python standard library. Two exponentiation
routines are provided:

* mod_pow delegates to the builtin three-argument pow for speed.
* mod_pow_ct is a square-and-multiply ladder whose multiply step is selected with a
  branch-free bit mask instead of an 'if' on the exponent bit. Python big integers
  are not constant time, so this is constant-time style, not a formal side-channel
  guarantee; it removes the trivially observable exponent-bit branch.

All public helpers validate their inputs and raise FieldError rather than silently
coercing invalid values.
"""

from __future__ import annotations

import hashlib

from .errors import FieldError

__all__ = [
    "PrimeField",
    "ct_eq",
    "ct_eq_bytes",
    "ct_select",
    "egcd",
    "is_probable_prime",
    "mod_inverse",
    "mod_inverse_fermat",
    "mod_pow",
    "mod_pow_ct",
]


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) with a*x + b*y == g == gcd(a, b).

    Implements the iterative Extended Euclidean Algorithm, so the recursion depth
    stays constant even for 2048-bit inputs.
    """
    if not isinstance(a, int) or isinstance(a, bool):
        raise FieldError("egcd expects an integer", details={"argument": "a"})
    if not isinstance(b, int) or isinstance(b, bool):
        raise FieldError("egcd expects an integer", details={"argument": "b"})
    old_r, r = abs(a), abs(b)
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if a < 0:
        old_s = -old_s
    if b < 0:
        old_t = -old_t
    return old_r, old_s, old_t


def mod_inverse(value: int, modulus: int) -> int:
    """Return the multiplicative inverse of value modulo modulus.

    Uses the Extended Euclidean Algorithm. Raises FieldError when the modulus is
    not greater than one, when the value is zero, or when the value is not coprime
    to the modulus.
    """
    if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 1:
        raise FieldError("modulus must be an integer greater than 1", details={"modulus": modulus})
    if not isinstance(value, int) or isinstance(value, bool):
        raise FieldError("value must be an integer")
    reduced = value % modulus
    if reduced == 0:
        raise FieldError("zero has no multiplicative inverse", details={"modulus": modulus})
    divisor, coefficient, _ = egcd(reduced, modulus)
    if divisor != 1:
        raise FieldError(
            "value is not invertible modulo the given modulus",
            details={"modulus": modulus, "gcd": divisor},
        )
    return coefficient % modulus


def mod_inverse_fermat(value: int, prime: int) -> int:
    """Return value**(prime-2) mod prime for a prime modulus.

    This is an independent cross-check for mod_inverse; callers must only use it
    when prime is known to be prime.
    """
    if not isinstance(prime, int) or isinstance(prime, bool) or prime <= 2:
        raise FieldError("prime modulus must be greater than 2", details={"modulus": prime})
    reduced = value % prime
    if reduced == 0:
        raise FieldError("zero has no multiplicative inverse", details={"modulus": prime})
    inverse = pow(reduced, prime - 2, prime)
    if reduced * inverse % prime != 1:
        raise FieldError("Fermat inverse failed: modulus is not prime", details={"modulus": prime})
    return inverse


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    """Return base**exponent mod modulus with strict argument validation."""
    if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 1:
        raise FieldError("modulus must be an integer greater than 1", details={"modulus": modulus})
    if not isinstance(exponent, int) or isinstance(exponent, bool) or exponent < 0:
        raise FieldError("exponent must be a non-negative integer")
    return pow(base % modulus, exponent, modulus)


def ct_select(bit: int, if_zero: int, if_one: int) -> int:
    """Branch-free selection: return if_zero when bit is 0, else if_one.

    Both branches are evaluated by the caller; only a bit mask decides which value
    survives, which keeps the exponent ladder free of secret-dependent branches.
    """
    if bit not in (0, 1):
        raise FieldError("selector bit must be 0 or 1", details={"bit": bit})
    if if_zero < 0 or if_one < 0:
        raise FieldError("ct_select operates on non-negative integers")
    mask = -bit
    return (if_zero & ~mask) | (if_one & mask)


def mod_pow_ct(base: int, exponent: int, modulus: int) -> int:
    """Constant-time style exponentiation over a fixed bit length.

    Every exponent bit performs exactly one squaring and one multiplication; the
    multiply result is merged with ct_select. Exponents are processed from the
    most significant bit so the ladder never branches on secret bits.
    """
    if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 1:
        raise FieldError("modulus must be an integer greater than 1", details={"modulus": modulus})
    if not isinstance(exponent, int) or isinstance(exponent, bool) or exponent < 0:
        raise FieldError("exponent must be a non-negative integer")
    result = 1 % modulus
    base_reduced = base % modulus
    for shift in range(exponent.bit_length() - 1, -1, -1):
        squared = result * result % modulus
        multiplied = squared * base_reduced % modulus
        result = ct_select((exponent >> shift) & 1, squared, multiplied)
    return result


def ct_eq(left: int, right: int) -> bool:
    """Compare two integers without early exit (XOR accumulation)."""
    if left < 0 or right < 0:
        raise FieldError("ct_eq operates on non-negative integers")
    return (left ^ right) == 0


def ct_eq_bytes(left: bytes, right: bytes) -> bool:
    """Compare two byte strings without early exit on the first differing byte."""
    if len(left) != len(right):
        return False
    difference = 0
    for left_byte, right_byte in zip(left, right, strict=True):
        difference |= left_byte ^ right_byte
    return difference == 0


def is_probable_prime(candidate: int, rounds: int = 32) -> bool:
    """Deterministic-base Miller-Rabin probable prime test.

    Bases are derived from SHA-256 of the candidate so repeated runs and tests are
    reproducible. Small primes are screened first, which keeps the 2048-bit group
    checks fast.
    """
    if not isinstance(candidate, int) or isinstance(candidate, bool):
        raise FieldError("primality test expects an integer")
    if candidate < 2:
        return False
    small_primes = (
        2,
        3,
        5,
        7,
        11,
        13,
        17,
        19,
        23,
        29,
        31,
        37,
        41,
        43,
        47,
        53,
        59,
        61,
        67,
        71,
        73,
        79,
        83,
        89,
        97,
    )
    for prime in small_primes:
        if candidate % prime == 0:
            return candidate == prime
    exponent = candidate - 1
    power = 0
    while exponent % 2 == 0:
        exponent //= 2
        power += 1
    digest = hashlib.sha256(candidate.to_bytes((candidate.bit_length() + 7) // 8, "big")).digest()
    span = candidate - 3
    for round_index in range(rounds):
        material = hashlib.sha256(digest + round_index.to_bytes(4, "big")).digest()
        base = 2 + int.from_bytes(material, "big") % span
        witness = pow(base, exponent, candidate)
        if witness in (1, candidate - 1):
            continue
        for _ in range(power - 1):
            witness = witness * witness % candidate
            if witness == candidate - 1:
                break
        else:
            return False
    return True


class PrimeField:
    """Arithmetic in the prime field F_modulus."""

    __slots__ = ("_modulus",)

    def __init__(self, modulus: int) -> None:
        if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 2:
            raise FieldError("field modulus must be an integer greater than 2")
        self._modulus = modulus

    @property
    def modulus(self) -> int:
        return self._modulus

    @property
    def zero(self) -> int:
        return 0

    @property
    def one(self) -> int:
        return 1 % self._modulus

    def normalize(self, value: int) -> int:
        if not isinstance(value, int) or isinstance(value, bool):
            raise FieldError("field elements must be integers")
        return value % self._modulus

    def add(self, left: int, right: int) -> int:
        return (self.normalize(left) + self.normalize(right)) % self._modulus

    def sub(self, left: int, right: int) -> int:
        return (self.normalize(left) - self.normalize(right)) % self._modulus

    def neg(self, value: int) -> int:
        return (-self.normalize(value)) % self._modulus

    def mul(self, left: int, right: int) -> int:
        return self.normalize(left) * self.normalize(right) % self._modulus

    def square(self, value: int) -> int:
        return self.mul(value, value)

    def pow(self, base: int, exponent: int) -> int:
        return mod_pow(self.normalize(base), exponent, self._modulus)

    def inverse(self, value: int) -> int:
        return mod_inverse(self.normalize(value), self._modulus)

    def div(self, numerator: int, denominator: int) -> int:
        return self.mul(numerator, self.inverse(denominator))

    def is_valid(self, value: int) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < self._modulus
