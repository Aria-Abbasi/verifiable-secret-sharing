"""Durable ledger storage, migrations and hash-chain tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from helpers import DEMO
from vss_api.storage import GENESIS_HASH, CeremonyStore, ceremony_digest
from vss_core.errors import NotFoundError


def _commitments(values: list[int] | None = None) -> tuple[int, ...]:
    return tuple(values or [pow(DEMO.g, 1, DEMO.p), pow(DEMO.g, 2, DEMO.p), pow(DEMO.g, 3, DEMO.p)])


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "ledger.db"
    CeremonyStore(path)
    CeremonyStore(path)
    with sqlite3.connect(path) as connection:
        versions = [row[0] for row in connection.execute("SELECT version FROM schema_migrations")]
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    assert versions == [1]
    assert {"ceremonies", "audit_log", "schema_migrations"} <= tables


def test_create_and_read_ceremony(tmp_path: Path) -> None:
    store = CeremonyStore(tmp_path / "ledger.db")
    commitments = _commitments()
    record = store.create_ceremony(
        group_name="demo-256",
        threshold=3,
        total=5,
        secret_length=12,
        commitments=commitments,
    )
    assert len(record["id"]) == 32
    assert record["group"] == "demo-256"
    assert record["commitments"] == [str(value) for value in commitments]
    assert record["digest"] == ceremony_digest("demo-256", 3, 5, 12, commitments)
    fetched = store.get_ceremony(record["id"])
    assert fetched == record
    with pytest.raises(NotFoundError):
        store.get_ceremony("missing")


def test_ceremony_digest_is_sensitive_to_every_field() -> None:
    base = ceremony_digest("demo-256", 3, 5, 12, [2, 4, 8])
    assert base == ceremony_digest("demo-256", 3, 5, 12, [2, 4, 8])
    assert base != ceremony_digest("demo-256", 4, 5, 12, [2, 4, 8])
    assert base != ceremony_digest("demo-256", 3, 6, 12, [2, 4, 8])
    assert base != ceremony_digest("demo-256", 3, 5, 13, [2, 4, 8])
    assert base != ceremony_digest("demo-256", 3, 5, 12, [2, 4, 9])
    assert base != ceremony_digest("rfc3526-2048", 3, 5, 12, [2, 4, 8])


def test_pagination_and_counts(tmp_path: Path) -> None:
    store = CeremonyStore(tmp_path / "ledger.db")
    created = [
        store.create_ceremony(
            group_name="demo-256",
            threshold=2,
            total=3,
            secret_length=index,
            commitments=_commitments()[:2],
        )
        for index in range(3)
    ]
    items, total = store.list_ceremonies(limit=2, offset=0)
    assert total == 3
    assert len(items) == 2
    remaining, total_again = store.list_ceremonies(limit=2, offset=2)
    assert total_again == 3
    assert len(remaining) == 1
    assert {item["id"] for item in items + remaining} == {record["id"] for record in created}


def test_audit_chain_verifies_and_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "ledger.db"
    store = CeremonyStore(path)
    store.create_ceremony(
        group_name="demo-256",
        threshold=2,
        total=3,
        secret_length=4,
        commitments=_commitments()[:2],
    )
    store.record_operation("combine", "a" * 64)
    store.record_operation("verify", "b" * 64)
    chain = store.verify_audit_chain()
    assert chain["ok"] is True
    assert chain["entries"] == 3
    assert chain["head"] != GENESIS_HASH
    entries, total = store.list_audit(limit=10, offset=0)
    assert total == 3
    assert [entry["seq"] for entry in entries] == [1, 2, 3]
    assert entries[1]["prevHash"] == entries[0]["entryHash"]
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE audit_log SET digest = ? WHERE seq = 2", ("c" * 64,))
    broken = store.verify_audit_chain()
    assert broken["ok"] is False
    assert broken["firstBadSeq"] == 2
    assert broken["reason"] == "hash_mismatch"


def test_audit_sequence_gap_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "ledger.db"
    store = CeremonyStore(path)
    store.record_operation("combine", "d" * 64)
    store.record_operation("verify", "e" * 64)
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM audit_log WHERE seq = 1")
    broken = store.verify_audit_chain()
    assert broken["ok"] is False
    assert broken["firstBadSeq"] == 2
    assert broken["reason"] == "sequence_gap"


def test_record_operation_rejects_unknown_actions(tmp_path: Path) -> None:
    store = CeremonyStore(tmp_path / "ledger.db")
    with pytest.raises(ValueError):
        store.record_operation("delete", "f" * 64)


def test_store_does_not_need_preexisting_directories(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "ledger.db"
    store = CeremonyStore(nested)
    record = store.create_ceremony(
        group_name="demo-256",
        threshold=1,
        total=1,
        secret_length=0,
        commitments=(pow(DEMO.g, 1, DEMO.p),),
    )
    assert store.get_ceremony(record["id"])["total"] == 1
