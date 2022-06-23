#!/usr/bin/env python3
"""Generate the committed cross-language interoperability fixtures.

The fixtures are produced deterministically from the Python SDK and consumed by
both the pytest suite and the Vitest suite. Run with:

    python scripts/generate_fixtures.py

The script writes two identical copies (tests/fixtures/interop.json and
ts/vss-sdk/test/fixtures/interop.json) so each test runner can load the data
without reaching outside its own project root.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "python"))

from vss_cli.vectors import derive_coefficients  # noqa: E402
from vss_core.codec import canonical_json, serialize_split  # noqa: E402
from vss_core.feldman import commit  # noqa: E402
from vss_core.field import PrimeField, mod_inverse, mod_pow  # noqa: E402
from vss_core.groups import get_group, list_groups  # noqa: E402
from vss_core.polynomial import evaluate  # noqa: E402
from vss_core.shamir import split_secret  # noqa: E402

PRIMARY_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "interop.json"
SECONDARY_FIXTURE = REPO_ROOT / "ts" / "vss-sdk" / "test" / "fixtures" / "interop.json"


def _decimal(value: int) -> str:
    return str(value)


def _split_vector(
    name: str,
    secret: bytes,
    threshold: int,
    total: int,
    group_name: str,
    label: str,
) -> dict[str, Any]:
    group = get_group(group_name)
    coefficients = derive_coefficients(secret, threshold, group, label)
    result = split_secret(secret, threshold, total, group, coefficients=coefficients)
    payload = serialize_split(result)
    parsed = json.loads(payload)
    return {
        "name": name,
        "group": group_name,
        "threshold": threshold,
        "total": total,
        "secretHex": secret.hex(),
        "secretUtf8": secret.decode("utf-8", errors="replace"),
        "secretLength": len(secret),
        "coefficients": [_decimal(coefficient) for coefficient in coefficients],
        "commitments": [_decimal(value) for value in result.commitments],
        "shares": [
            {"index": share.index, "value": _decimal(share.value)} for share in result.shares
        ],
        "checksum": parsed["checksum"],
        "payload": payload,
    }


def build_document() -> dict[str, Any]:
    """Build the complete fixture document (pure, used by tests for drift checks)."""
    demo = get_group("demo-256")
    production = get_group("rfc3526-2048")

    inverse_vectors = []
    for value in (1, 2, 3, 7, 17, 123456789, demo.q - 1):
        inverse_vectors.append(
            {
                "modulus": _decimal(demo.q),
                "value": _decimal(value),
                "inverse": _decimal(mod_inverse(value, demo.q)),
            }
        )
    inverse_vectors.append(
        {
            "modulus": "97",
            "value": "53",
            "inverse": _decimal(mod_inverse(53, 97)),
        }
    )

    power_vectors = [
        {
            "base": _decimal(demo.g),
            "exponent": exponent,
            "modulus": _decimal(demo.p),
            "result": _decimal(mod_pow(demo.g, int(exponent, 10), demo.p)),
        }
        for exponent in ("0", "1", "2", "12345", _decimal(demo.q - 1))
    ]
    power_vectors.append(
        {
            "base": _decimal(production.g),
            "exponent": _decimal(production.q - 1),
            "modulus": _decimal(production.p),
            "result": _decimal(mod_pow(production.g, production.q - 1, production.p)),
        }
    )

    polynomial_vectors = [
        {
            "group": "demo-256",
            "coefficients": ["1", "2", "3"],
            "x": "7",
            "value": _decimal(evaluate([1, 2, 3], 7, PrimeField(demo.q))),
        },
        {
            "group": "demo-256",
            "coefficients": ["42", _decimal(demo.q - 5), "0", "9"],
            "x": "11",
            "value": _decimal(evaluate([42, demo.q - 5, 0, 9], 11, PrimeField(demo.q))),
        },
    ]

    commitment_vectors = []
    for group_name, coefficients in (
        ("demo-256", (1, 2, 3, 4, 5)),
        ("rfc3526-2048", (7, 11, 13)),
    ):
        group = get_group(group_name)
        commitment_vectors.append(
            {
                "group": group_name,
                "coefficients": [_decimal(coefficient) for coefficient in coefficients],
                "commitments": [_decimal(value) for value in commit(coefficients, group)],
            }
        )

    splits = [
        _split_vector(
            "demo-utf8",
            "cross-language secret \u2713".encode("utf-8"),
            3,
            5,
            "demo-256",
            "interop-demo-utf8",
        ),
        _split_vector(
            "demo-single-byte",
            b"x",
            1,
            1,
            "demo-256",
            "interop-demo-single",
        ),
        _split_vector(
            "rfc3526-interop",
            b"RFC 3526 interop",
            2,
            3,
            "rfc3526-2048",
            "interop-rfc3526",
        ),
    ]

    canonical_vectors = [
        {
            "object": {"b": 1, "a": [2, 3], "nested": {"z": "0", "a": "\u2713"}},
            "json": canonical_json({"b": 1, "a": [2, 3], "nested": {"z": "0", "a": "\u2713"}}),
        },
        {
            "object": {"shares": [{"value": "10", "index": 1}], "threshold": 2, "version": 1},
            "json": canonical_json(
                {"shares": [{"value": "10", "index": 1}], "threshold": 2, "version": 1}
            ),
        },
    ]

    sha_vectors = [
        {"input": "", "utf8Hex": hashlib.sha256(b"").hexdigest()},
        {"input": "abc", "utf8Hex": hashlib.sha256(b"abc").hexdigest()},
        {
            "input": "verifiable secret sharing",
            "utf8Hex": hashlib.sha256(b"verifiable secret sharing").hexdigest(),
        },
    ]

    return {
        "version": 1,
        "generator": "scripts/generate_fixtures.py",
        "groups": {
            name: {
                "p": _decimal(get_group(name).p),
                "q": _decimal(get_group(name).q),
                "g": _decimal(get_group(name).g),
                "maxSecretBytes": get_group(name).max_secret_bytes,
            }
            for name in [group.name for group in list_groups()]
        },
        "vectors": {
            "modInverse": inverse_vectors,
            "modPow": power_vectors,
            "polynomial": polynomial_vectors,
            "commitments": commitment_vectors,
            "sha256": sha_vectors,
        },
        "splits": splits,
        "canonical": canonical_vectors,
        "expectedErrorCodes": [
            "checksum_mismatch",
            "commitment_mismatch",
            "decode_error",
            "duplicate_share_index",
            "insufficient_shares",
            "invalid_field_element",
            "invalid_payload",
            "invalid_share_index",
            "invalid_threshold",
            "invalid_total",
            "secret_too_large",
            "unknown_field",
            "unknown_group",
            "unsupported_version",
            "verification_failed",
        ],
    }


def write_fixtures() -> dict[str, Any]:
    document = build_document()
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    for target in (PRIMARY_FIXTURE, SECONDARY_FIXTURE):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return document


def main() -> int:
    document = write_fixtures()
    print(f"wrote {PRIMARY_FIXTURE.relative_to(REPO_ROOT)}")
    print(f"wrote {SECONDARY_FIXTURE.relative_to(REPO_ROOT)}")
    print(
        f"{len(document['splits'])} split vectors, "
        f"{sum(len(values) for values in document['vectors'].values())} primitive vectors"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
