"""Durable SQLite storage for the ceremony ledger.

Two invariants make the ledger useful for audits:

1. Only public ceremony metadata is persisted. Commitments are public by design
   in Feldman VSS; the secret and the share values are never written.
2. Every mutation appends a hash-chained audit entry, so deleting or editing a
   past row invalidates the chain and is detected by the verify endpoint.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vss_core.codec import canonical_json, sha256_hex
from vss_core.errors import NotFoundError

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
GENESIS_HASH = "0" * 64
SCHEMA_VERSION = 1


def utc_now() -> str:
    """ISO-8601 UTC timestamp with millisecond precision and a Z suffix."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ceremony_digest(
    group_name: str,
    threshold: int,
    total: int,
    secret_length: int,
    commitments: Sequence[int],
) -> str:
    """Digest over the public ceremony metadata (never over secret material)."""
    body = {
        "group": group_name,
        "threshold": threshold,
        "total": total,
        "secretLength": secret_length,
        "commitments": [str(commitment) for commitment in commitments],
    }
    return sha256_hex(canonical_json(body).encode("utf-8"))


class CeremonyStore:
    """SQLite-backed ceremony and audit ledger."""

    def __init__(self, database_path: Path | str) -> None:
        self.path = Path(database_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._migrate()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
        return connection

    def _migrate(self) -> None:
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            applied = {
                row["version"]
                for row in connection.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for migration in sorted(MIGRATIONS_DIR.glob("*.sql")):
                version_text = migration.stem.split("_", 1)[0]
                version = int(version_text)
                if version in applied:
                    continue
                script = migration.read_text(encoding="utf-8")
                connection.executescript(script)
                connection.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, utc_now()),
                )

    def create_ceremony(
        self,
        *,
        group_name: str,
        threshold: int,
        total: int,
        secret_length: int,
        commitments: Sequence[int],
        action: str = "split",
    ) -> dict[str, Any]:
        """Persist ceremony metadata and append the corresponding audit entry."""
        ceremony_id = uuid.uuid4().hex
        commitments_json = canonical_json([str(commitment) for commitment in commitments])
        digest = ceremony_digest(group_name, threshold, total, secret_length, commitments)
        created_at = utc_now()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO ceremonies (id, group_name, threshold, total, secret_length, "
                "commitments, digest, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ceremony_id,
                    group_name,
                    threshold,
                    total,
                    secret_length,
                    commitments_json,
                    digest,
                    created_at,
                ),
            )
            self._append_audit(connection, action, ceremony_id, digest)
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()
        return {
            "id": ceremony_id,
            "group": group_name,
            "threshold": threshold,
            "total": total,
            "secretLength": secret_length,
            "commitments": [str(commitment) for commitment in commitments],
            "digest": digest,
            "createdAt": created_at,
        }

    def record_operation(self, action: str, digest: str) -> dict[str, Any]:
        """Append a standalone audit entry (combine/verify operations)."""
        if action not in {"combine", "verify"}:
            raise ValueError("unsupported audit action")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            entry = self._append_audit(connection, action, None, digest)
            connection.execute("COMMIT")
        except Exception:
            connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()
        return entry

    def _append_audit(
        self,
        connection: sqlite3.Connection,
        action: str,
        ceremony_id: str | None,
        digest: str,
    ) -> dict[str, Any]:
        row = connection.execute(
            "SELECT COALESCE(MAX(seq), 0) AS last_seq FROM audit_log"
        ).fetchone()
        seq = int(row["last_seq"]) + 1
        previous = connection.execute(
            "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = previous["entry_hash"] if previous is not None else GENESIS_HASH
        created_at = utc_now()
        body = {
            "seq": seq,
            "action": action,
            "ceremonyId": ceremony_id,
            "digest": digest,
            "prevHash": prev_hash,
            "createdAt": created_at,
        }
        entry_hash = sha256_hex(canonical_json(body).encode("utf-8"))
        connection.execute(
            "INSERT INTO audit_log (seq, action, ceremony_id, digest, prev_hash, entry_hash, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (seq, action, ceremony_id, digest, prev_hash, entry_hash, created_at),
        )
        return {
            "seq": seq,
            "action": action,
            "ceremonyId": ceremony_id,
            "digest": digest,
            "prevHash": prev_hash,
            "entryHash": entry_hash,
            "createdAt": created_at,
        }

    def get_ceremony(self, ceremony_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM ceremonies WHERE id = ?", (ceremony_id,)
            ).fetchone()
        if row is None:
            raise NotFoundError("ceremony not found", details={"id": ceremony_id})
        return self._row_to_ceremony(row)

    def list_ceremonies(self, *, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
        with self._connect() as connection:
            total = int(
                connection.execute("SELECT COUNT(*) AS total FROM ceremonies").fetchone()["total"]
            )
            rows = connection.execute(
                "SELECT * FROM ceremonies ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._row_to_ceremony(row) for row in rows], total

    def list_audit(self, *, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
        with self._connect() as connection:
            total = int(
                connection.execute("SELECT COUNT(*) AS total FROM audit_log").fetchone()["total"]
            )
            rows = connection.execute(
                "SELECT * FROM audit_log ORDER BY seq ASC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._row_to_audit(row) for row in rows], total

    def verify_audit_chain(self) -> dict[str, Any]:
        """Recompute the whole hash chain and report the first inconsistency."""
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
        previous_hash = GENESIS_HASH
        expected_seq = 1
        for row in rows:
            if int(row["seq"]) != expected_seq:
                return {
                    "ok": False,
                    "entries": len(rows),
                    "head": previous_hash,
                    "firstBadSeq": int(row["seq"]),
                    "reason": "sequence_gap",
                }
            body = {
                "seq": int(row["seq"]),
                "action": row["action"],
                "ceremonyId": row["ceremony_id"],
                "digest": row["digest"],
                "prevHash": row["prev_hash"],
                "createdAt": row["created_at"],
            }
            recomputed = sha256_hex(canonical_json(body).encode("utf-8"))
            if row["prev_hash"] != previous_hash or recomputed != row["entry_hash"]:
                return {
                    "ok": False,
                    "entries": len(rows),
                    "head": previous_hash,
                    "firstBadSeq": int(row["seq"]),
                    "reason": "hash_mismatch",
                }
            previous_hash = row["entry_hash"]
            expected_seq += 1
        return {
            "ok": True,
            "entries": len(rows),
            "head": previous_hash,
            "firstBadSeq": None,
            "reason": None,
        }

    @staticmethod
    def _row_to_ceremony(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "group": row["group_name"],
            "threshold": int(row["threshold"]),
            "total": int(row["total"]),
            "secretLength": int(row["secret_length"]),
            "commitments": json.loads(row["commitments"]),
            "digest": row["digest"],
            "createdAt": row["created_at"],
        }

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "seq": int(row["seq"]),
            "action": row["action"],
            "ceremonyId": row["ceremony_id"],
            "digest": row["digest"],
            "prevHash": row["prev_hash"],
            "entryHash": row["entry_hash"],
            "createdAt": row["created_at"],
        }
