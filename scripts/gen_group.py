#!/usr/bin/env python3
"""Reproduce the 256-bit demo safe prime used by the test suite.

The search is fully deterministic: candidates come from SHA-256(seed || counter)
and Miller-Rabin bases are derived from the candidate itself, so anyone can
rerun this script and obtain the same group parameters.

Usage:
    python scripts/gen_group.py            # verify the committed demo group
    python scripts/gen_group.py --show     # print p, q and a generator
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from vss_core.groups import get_group  # noqa: E402

SEED = b"vss-demo-safe-prime-v2"
ITERATIONS = 200_000


def is_probable_prime(candidate: int, rounds: int = 48) -> bool:
    """Miller-Rabin with deterministic, SHA-256 derived bases."""
    if candidate < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        if candidate % small == 0:
            return candidate == small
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


def find_group(seed: bytes = SEED, circuits: int = ITERATIONS) -> tuple[int, int, int, int]:
    """Return (index, p, q, g) for the first safe prime in the seed sequence."""
    for index in range(circuits):
        digest = hashlib.sha256(seed + index.to_bytes(8, "big")).digest()
        q = int.from_bytes(digest, "big") | (1 << 254) | 1
        if q.bit_length() != 255 or not is_probable_prime(q):
            continue
        p = 2 * q + 1
        if p.bit_length() != 256 or not is_probable_prime(p):
            continue
        generator = 2
        for base in range(2, 100):
            candidate_generator = pow(base, 2, p)
            if candidate_generator != 1 and pow(candidate_generator, q, p) == 1:
                generator = candidate_generator
                break
        return index, p, q, generator
    raise SystemExit(f"no safe prime found in {circuits} candidates")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show", action="store_true", help="print the generated parameters")
    args = parser.parse_args()
    index, p, q, g = find_group()
    committed = get_group("demo-256")
    print(f"found safe prime at candidate index {index}")
    print(f"p bits: {p.bit_length()}, q bits: {q.bit_length()}, generator: {g}")
    if (p, q, g) != (committed.p, committed.q, committed.g):
        print("MISMATCH: committed demo-256 group is not reproducible from this seed")
        return 1
    print("committed demo-256 group matches the deterministic search")
    if args.show:
        print(f"p = 0x{p:x}")
        print(f"q = 0x{q:x}")
        print(f"g = {g}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
