"""Shared pytest fixtures and deterministic Hypothesis settings."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

warnings.filterwarnings("ignore", message="Using .*starlette.testclient.*")

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "interop.json"
REPO_ROOT = Path(__file__).resolve().parents[1]


def pytest_configure(config: pytest.Config) -> None:
    settings.register_profile(
        "vss",
        max_examples=40,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.load_profile("vss")


@pytest.fixture(scope="session")
def interop() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT
