"""Group parameter and primality tests."""

from __future__ import annotations

import importlib.util
from dataclasses import replace
from pathlib import Path

import pytest
from vss_core.errors import InvalidGroupError, UnknownGroupError
from vss_core.field import is_probable_prime, mod_pow
from vss_core.groups import (
    DEFAULT_GROUP_NAME,
    GROUP_NAMES,
    get_group,
    list_groups,
    validate_group_parameters,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load " + filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_default_group_is_the_production_group() -> None:
    assert DEFAULT_GROUP_NAME == "rfc3526-2048"
    assert get_group().name == "rfc3526-2048"
    assert GROUP_NAMES == ("rfc3526-2048", "demo-256")


def test_list_groups_returns_production_first() -> None:
    groups = list_groups()
    assert [group.name for group in groups] == list(GROUP_NAMES)
    assert groups[0].production is True
    assert groups[1].production is False


def test_group_structure_matches_safe_prime_definition() -> None:
    for group in list_groups():
        assert group.p == 2 * group.q + 1
        assert group.g > 1
        assert group.g < group.p
        assert mod_pow(group.g, group.q, group.p) == 1
        assert mod_pow(group.g, 2, group.p) != 1
        assert group.q.bit_length() >= 255


def test_group_registry_matches_fixture(interop: dict) -> None:
    for name, parameters in interop["groups"].items():
        group = get_group(name)
        assert str(group.p) == parameters["p"]
        assert str(group.q) == parameters["q"]
        assert str(group.g) == parameters["g"]
        assert group.max_secret_bytes == parameters["maxSecretBytes"]


def test_max_secret_bytes_accounts_for_the_length_prefix() -> None:
    assert get_group("demo-256").max_secret_bytes == 27
    assert get_group("rfc3526-2048").max_secret_bytes == 251


def test_unknown_group_is_rejected() -> None:
    with pytest.raises(UnknownGroupError) as excinfo:
        get_group("secp256k1")
    assert excinfo.value.code == "unknown_group"
    assert "supported" in excinfo.value.details
    with pytest.raises(UnknownGroupError):
        get_group(123)  # type: ignore[arg-type]


def test_group_to_dict_round_trips_through_strings() -> None:
    payload = get_group("demo-256").to_dict()
    assert payload["name"] == "demo-256"
    assert payload["p"] == str(get_group("demo-256").p)
    assert payload["maxSecretBytes"] == 27
    assert payload["production"] is False


def test_in_subgroup_checks() -> None:
    group = get_group("demo-256")
    assert group.in_subgroup(group.g) is True
    assert group.in_subgroup(1) is True
    assert group.in_subgroup(0) is False
    assert group.in_subgroup(group.p - 1) is False
    assert group.in_subgroup(group.p) is False
    assert group.in_subgroup(True) is False


def test_full_group_validation_accepts_the_registry() -> None:
    for group in list_groups():
        validate_group_parameters(group)


def test_broken_group_parameters_are_rejected() -> None:
    demo = get_group("demo-256")
    with pytest.raises(InvalidGroupError):
        validate_group_parameters(replace(demo, p=demo.p + 2))
    with pytest.raises(InvalidGroupError):
        validate_group_parameters(replace(demo, g=1))
    with pytest.raises(InvalidGroupError):
        validate_group_parameters(replace(demo, q=demo.q + 2))


def test_rfc3526_group_is_a_probable_safe_prime() -> None:
    group = get_group("rfc3526-2048")
    assert group.p.bit_length() == 2048
    assert is_probable_prime(group.p)
    assert is_probable_prime(group.q)
    assert (group.p - 1) // 2 == group.q


def test_demo_group_regenerates_from_the_committed_script() -> None:
    script = _load_script("gen_group", "gen_group.py")
    index, p, q, g = script.find_group()
    demo = get_group("demo-256")
    assert index == 83893
    assert (p, q, g) == (demo.p, demo.q, demo.g)
