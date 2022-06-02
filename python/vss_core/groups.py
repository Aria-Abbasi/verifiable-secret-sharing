"""Named safe-prime groups used by Shamir sharing and Feldman commitments.

A group is the tuple (p, q, g) where p = 2q + 1 is a safe prime, q is the prime
order of the quadratic-residue subgroup of Z_p^* and g generates that subgroup.
Share values and polynomial coefficients live in Z_q; commitments and share
verification live in Z_p.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass

from .errors import InvalidGroupError, UnknownGroupError
from .field import is_probable_prime

__all__ = [
    "DEFAULT_GROUP_NAME",
    "GROUP_NAMES",
    "Group",
    "get_group",
    "list_groups",
    "validate_group_parameters",
]

DEFAULT_GROUP_NAME = "rfc3526-2048"

# RFC 3526, section 3: 2048-bit MODP group (id 14). p is a safe prime and g = 2
# generates the subgroup of quadratic residues of order q = (p - 1) / 2.
_RFC3526_2048_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)

# 256-bit safe prime generated with scripts/gen_group.py from the fixed seed
# "vss-demo-safe-prime-v2". The generator 4 = 2^2 generates the order-q subgroup.
# This group exists for fast tests and the interactive playground only; it is not
# large enough for production use.
_DEMO_256_P = int("89ff6053550bcf199eae6e8dc40a6a24375cb907b89729b86c7d928827f240df", 16)


@functools.lru_cache(maxsize=8192)
def _is_subgroup_member(p: int, q: int, value: int) -> bool:
    if not 1 <= value < p:
        return False
    return pow(value, q, p) == 1


@dataclass(frozen=True, slots=True)
class Group:
    """A safe-prime group with a generator of the prime-order subgroup."""

    name: str
    p: int
    q: int
    g: int
    security_bits: int
    production: bool
    description: str

    @property
    def max_secret_bytes(self) -> int:
        """Largest secret that fits in one Z_q element after the length prefix."""
        return (self.q.bit_length() - 1) // 8 - 4

    def in_subgroup(self, value: int) -> bool:
        """Return True when value is a non-zero element of the order-q subgroup."""
        if not isinstance(value, int) or isinstance(value, bool):
            return False
        return _is_subgroup_member(self.p, self.q, value)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "p": str(self.p),
            "q": str(self.q),
            "g": str(self.g),
            "securityBits": self.security_bits,
            "production": self.production,
            "description": self.description,
            "maxSecretBytes": self.max_secret_bytes,
        }


_GROUPS: dict[str, Group] = {
    "rfc3526-2048": Group(
        name="rfc3526-2048",
        p=_RFC3526_2048_P,
        q=(_RFC3526_2048_P - 1) // 2,
        g=2,
        security_bits=110,
        production=True,
        description=(
            "RFC 3526 2048-bit MODP group with q = (p-1)/2 and generator 2; "
            "the default production group."
        ),
    ),
    "demo-256": Group(
        name="demo-256",
        p=_DEMO_256_P,
        q=(_DEMO_256_P - 1) // 2,
        g=4,
        security_bits=0,
        production=False,
        description=(
            "256-bit safe-prime group for fast tests and the browser playground; "
            "do not use it to protect real secrets."
        ),
    ),
}

GROUP_NAMES: tuple[str, ...] = tuple(_GROUPS)


def list_groups() -> list[Group]:
    """Return every registered group, production groups first."""
    return [get_group(name) for name in GROUP_NAMES]


def get_group(name: str | None = None) -> Group:
    """Return the group registered under name (defaults to RFC 3526 2048-bit)."""
    resolved = DEFAULT_GROUP_NAME if name is None else name
    if not isinstance(resolved, str):
        raise UnknownGroupError("group name must be a string", details={"group": resolved})
    group = _GROUPS.get(resolved)
    if group is None:
        raise UnknownGroupError(
            "unknown group", details={"group": resolved, "supported": list(GROUP_NAMES)}
        )
    _validate_structure(group)
    return group


@functools.cache
def _validate_structure(group: Group) -> None:
    if group.p <= 2 or group.q <= 1 or group.p != 2 * group.q + 1:
        raise InvalidGroupError(
            "group parameters must satisfy p = 2q + 1",
            details={"group": group.name},
        )
    if not 1 < group.g < group.p:
        raise InvalidGroupError("generator out of range", details={"group": group.name})
    if pow(group.g, group.q, group.p) != 1 or group.g == 1:
        raise InvalidGroupError(
            "generator does not generate the order-q subgroup",
            details={"group": group.name},
        )


def validate_group_parameters(group: Group) -> None:
    """Full validation including primality of p and q (slow, test only)."""
    _validate_structure(group)
    if not is_probable_prime(group.p):
        raise InvalidGroupError("p is not prime", details={"group": group.name})
    if not is_probable_prime(group.q):
        raise InvalidGroupError("q is not prime", details={"group": group.name})
