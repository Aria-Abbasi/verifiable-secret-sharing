"""Cross-language interoperability fixtures (Python <-> TypeScript)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from helpers import DEMO
from vss_core.codec import (
    canonical_json,
    compute_checksum,
    parse_split,
    serialize_split,
    split_body,
)
from vss_core.errors import VssError
from vss_core.feldman import commit, verify_shares
from vss_core.field import PrimeField, mod_inverse, mod_pow
from vss_core.groups import get_group
from vss_core.polynomial import evaluate
from vss_core.shamir import combine_secret, encode_secret, split_secret

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "interop.json"
TS_FIXTURE = REPO_ROOT / "ts" / "vss-sdk" / "test" / "fixtures" / "interop.json"
TS_EMITTED = REPO_ROOT / "ts" / "vss-sdk" / "test" / "fixtures" / "ts-split.json"


def _load_generator():
    spec = importlib.util.spec_from_file_location(
        "generate_fixtures", REPO_ROOT / "scripts" / "generate_fixtures.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load generate_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_both_fixture_copies_are_identical() -> None:
    assert FIXTURE.read_bytes() == TS_FIXTURE.read_bytes()


def test_fixture_is_reproducible_from_the_committed_script(interop: dict) -> None:
    generated = _load_generator().build_document()
    assert generated == interop
    assert generated["generator"] == "scripts/generate_fixtures.py"


def test_primitive_vectors_match_python(interop: dict) -> None:
    for vector in interop["vectors"]["modInverse"]:
        assert str(mod_inverse(int(vector["value"]), int(vector["modulus"]))) == vector["inverse"]
    for vector in interop["vectors"]["modPow"]:
        assert (
            str(mod_pow(int(vector["base"]), int(vector["exponent"]), int(vector["modulus"])))
            == vector["result"]
        )
    for vector in interop["vectors"]["polynomial"]:
        group = get_group(vector["group"])
        field = PrimeField(group.q)
        coefficients = [int(value) for value in vector["coefficients"]]
        assert str(evaluate(coefficients, int(vector["x"]), field)) == vector["value"]
    for vector in interop["vectors"]["commitments"]:
        group = get_group(vector["group"])
        commitments = commit(tuple(int(value) for value in vector["coefficients"]), group)
        assert [str(value) for value in commitments] == vector["commitments"]


def test_python_splits_are_canonical_and_self_consistent(interop: dict) -> None:
    for vector in interop["splits"]:
        group = get_group(vector["group"])
        parsed = parse_split(vector["payload"])
        assert parsed.group.name == vector["group"]
        assert parsed.threshold == vector["threshold"]
        assert parsed.total == vector["total"]
        assert parsed.secret_length == vector["secretLength"]
        assert [str(value) for value in parsed.commitments] == vector["commitments"]
        assert [share.to_dict() for share in parsed.shares] == vector["shares"]
        assert serialize_split(parsed) == vector["payload"]
        secret = bytes.fromhex(vector["secretHex"])
        assert combine_secret(parsed.shares[: parsed.threshold], group) == secret
        assert encode_secret(secret, group) == int(vector["coefficients"][0])
        reports = verify_shares(
            parsed.shares, parsed.commitments, group, threshold=parsed.threshold
        )
        assert all(report.ok for report in reports)
        assert parsed.checksum == compute_checksum(split_body(parsed))
        assert parsed.checksum == vector["checksum"]


def test_ts_dealer_payload_is_verifiable_by_python() -> None:
    emitted = json.loads(TS_EMITTED.read_text(encoding="utf-8"))
    assert emitted["generator"] == "ts/vss-sdk/scripts/emit-interop.mjs"
    parsed = parse_split(emitted["payload"])
    assert parsed.checksum == emitted["checksum"]
    assert parsed.group.name == emitted["group"]
    assert parsed.threshold == emitted["threshold"]
    assert parsed.total == emitted["total"]
    assert [str(commitment) for commitment in parsed.commitments] == emitted["commitments"]
    assert [share.to_dict() for share in parsed.shares] == emitted["shares"]
    reports = verify_shares(
        parsed.shares, parsed.commitments, parsed.group, threshold=parsed.threshold
    )
    assert all(report.ok for report in reports)
    secret = bytes.fromhex(emitted["secretHex"])
    assert combine_secret(parsed.shares[: parsed.threshold], parsed.group) == secret
    assert encode_secret(secret, parsed.group) == int(emitted["coefficients"][0])
    assert serialize_split(parsed) == emitted["payload"]


def test_python_can_also_produce_the_ts_payload_shape(interop: dict) -> None:
    group = get_group("demo-256")
    secret = "TS dealer -> Py \u2713".encode()
    coefficients = tuple(int(value) for value in json.loads(TS_EMITTED.read_text())["coefficients"])
    result = split_secret(secret, 3, 4, group, coefficients=coefficients)
    payload = serialize_split(result)
    assert json.loads(payload)["checksum"] == json.loads(TS_EMITTED.read_text())["checksum"]
    assert payload == json.loads(TS_EMITTED.read_text())["payload"]


def test_canonical_vectors_are_shared(interop: dict) -> None:
    for vector in interop["canonical"]:
        assert canonical_json(vector["object"]) == vector["json"]


def _error_codes() -> set[str]:
    codes: set[str] = set()
    pending = [VssError]
    while pending:
        current = pending.pop()
        codes.add(current.code)
        pending.extend(current.__subclasses__())
    return codes


def test_fixture_error_codes_exist_in_python() -> None:
    codes = _error_codes()
    missing = set()  # type: set[str]
    for code in _load_generator().build_document()["expectedErrorCodes"]:
        if code not in codes:
            missing.add(code)
    assert missing == set()


def test_demo_group_constants_match_fixture(interop: dict) -> None:
    assert str(DEMO.p) == interop["groups"]["demo-256"]["p"]
    assert str(DEMO.q) == interop["groups"]["demo-256"]["q"]
    assert str(DEMO.g) == interop["groups"]["demo-256"]["g"]
