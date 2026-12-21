"""Durable seal state and the decision journal.

A seal must survive a restart of this service: if it lived only in memory, a
crash would quietly unseal every sandbox. Seals are written with
`synchronous=FULL` before the triggering request is allowed to proceed.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS seals (
  sandbox_id   TEXT PRIMARY KEY,
  sandbox_name TEXT NOT NULL,
  sealed_at    REAL NOT NULL,
  source       TEXT NOT NULL,
  trigger      TEXT NOT NULL,
  unsealed_at  REAL,
  unsealed_by  TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ts           REAL NOT NULL,
  sandbox_id   TEXT NOT NULL,
  sandbox_name TEXT NOT NULL,
  kind         TEXT NOT NULL,
  data         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_sandbox ON events(sandbox_id, id);
"""


@dataclass(frozen=True)
class Seal:
    sandbox_id: str
    sandbox_name: str
    sealed_at: float
    source: str
    trigger: dict[str, Any]
    unsealed_at: float | None = None
    unsealed_by: str | None = None

    @property
    def active(self) -> bool:
        return self.unsealed_at is None


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(SCHEMA)

    # Seal state is always read from the database: Snowline writes it, while the
    # courier and the CLI read it from other processes. A per-process cache would
    # let one of them act on a stale view. A primary-key lookup costs microseconds.
    _COLS = "sandbox_id, sandbox_name, sealed_at, source, trigger, unsealed_at, unsealed_by"

    def _all_seals(self) -> Iterator[Seal]:
        for row in self._db.execute(f"SELECT {self._COLS} FROM seals"):
            yield Seal(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5], row[6])

    def seal_of(self, sandbox_id: str) -> Seal | None:
        row = self._db.execute(f"SELECT {self._COLS} FROM seals WHERE sandbox_id = ?", (sandbox_id,)).fetchone()
        if row is None or row[5] is not None:
            return None
        return Seal(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5], row[6])

    def is_sealed(self, sandbox_id: str) -> bool:
        return self.seal_of(sandbox_id) is not None

    def seal(self, sandbox_id: str, sandbox_name: str, source: str, trigger: dict[str, Any]) -> tuple[Seal, bool]:
        """Seal a sandbox. Returns (seal, newly_sealed). Idempotent: the first trigger wins."""
        with self._lock:
            existing = self.seal_of(sandbox_id)
            if existing:
                return existing, False
            seal = Seal(sandbox_id, sandbox_name, time.time(), source, trigger)
            self._db.execute(
                "INSERT OR REPLACE INTO seals (sandbox_id, sandbox_name, sealed_at, source, trigger, unsealed_at, unsealed_by)"
                " VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                (sandbox_id, sandbox_name, seal.sealed_at, source, json.dumps(trigger)),
            )
            return seal, True

    def unseal(self, sandbox_id: str, by: str) -> Seal | None:
        with self._lock:
            seal = self.seal_of(sandbox_id)
            if not seal:
                return None
            now = time.time()
            self._db.execute(
                "UPDATE seals SET unsealed_at = ?, unsealed_by = ? WHERE sandbox_id = ?",
                (now, by, sandbox_id),
            )
            return Seal(seal.sandbox_id, seal.sandbox_name, seal.sealed_at, seal.source, seal.trigger, now, by)

    def seals(self) -> list[Seal]:
        return sorted(self._all_seals(), key=lambda s: s.sealed_at)

    def record(self, sandbox_id: str, sandbox_name: str, kind: str, data: dict[str, Any]) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO events (ts, sandbox_id, sandbox_name, kind, data) VALUES (?, ?, ?, ?, ?)",
                (time.time(), sandbox_id, sandbox_name, kind, json.dumps(data, sort_keys=True)),
            )
            return int(cur.lastrowid)

    def events(self, after_id: int = 0, limit: int = 500, sandbox_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT id, ts, sandbox_id, sandbox_name, kind, data FROM events WHERE id > ?"
        args: list[Any] = [after_id]
        if sandbox_id:
            q += " AND sandbox_id = ?"
            args.append(sandbox_id)
        q += " ORDER BY id LIMIT ?"
        args.append(limit)
        return [
            {"id": r[0], "ts": r[1], "sandbox_id": r[2], "sandbox": r[3], "kind": r[4], **json.loads(r[5])}
            for r in self._db.execute(q, args)
        ]
