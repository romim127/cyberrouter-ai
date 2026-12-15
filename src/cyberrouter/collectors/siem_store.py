"""Durable local history for SIEM routing decisions."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any


class SIEMStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=10)) as connection, connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, event_key BLOB NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS sources (
                    name TEXT PRIMARY KEY, checked_at TEXT NOT NULL,
                    last_success_at TEXT, event_count INTEGER, error TEXT
                )"""
            )
            yield connection

    def contains(self, key: bytes) -> bool:
        with self.connection() as connection:
            return connection.execute("SELECT 1 FROM events WHERE event_key = ?", (key,)).fetchone() is not None

    def save(self, key: bytes, payload: dict[str, Any]) -> bool:
        with self.connection() as connection:
            result = connection.execute(
                "INSERT INTO events (event_key, payload) VALUES (?, ?) ON CONFLICT(event_key) DO NOTHING",
                (key, json.dumps(payload, ensure_ascii=False)),
            )
            return result.rowcount == 1

    def record_source(self, name: str, checked_at: str, count: int | None, error: str | None) -> None:
        with self.connection() as connection:
            connection.execute(
                """INSERT INTO sources VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET
                     checked_at = excluded.checked_at,
                     last_success_at = COALESCE(excluded.last_success_at, sources.last_success_at),
                     event_count = excluded.event_count, error = excluded.error""",
                (name, checked_at, checked_at if error is None else None, count, error),
            )

    def snapshot(self, limit: int, source_names: list[str]) -> dict[str, Any]:
        with self.connection() as connection:
            connection.execute("BEGIN")
            rows = connection.execute("SELECT id, payload FROM events ORDER BY id DESC LIMIT ?", (limit,))
            events = [{"id": event_id, **json.loads(payload)} for event_id, payload in rows]
            total = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            sources = {
                name: {
                    "name": name, "checked_at": checked, "last_success_at": success,
                    "event_count": count, "error": error,
                }
                for name, checked, success, count, error in connection.execute("SELECT * FROM sources")
            }
        return {
            "events": events,
            "total": total,
            "sources": [sources.get(name, {"name": name}) for name in source_names],
        }
