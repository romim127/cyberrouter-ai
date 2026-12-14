"""Local incident review and operator feedback for Help Us."""

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, cast

from fastapi import HTTPException

from ..collectors.siem_store import SIEMStore

INCIDENT = "(json_extract(payload, '$.severity') IN ('ALERTA', 'CRITICA') OR json_extract(payload, '$.should_escalate') = 1)"


def ensure_decisions(db: sqlite3.Connection) -> None:
    db.execute(
            """CREATE TABLE IF NOT EXISTS help_us_decisions (
                event_id INTEGER PRIMARY KEY, status TEXT NOT NULL,
                note TEXT NOT NULL, decided_at TEXT NOT NULL
            )"""
    )


def incident_board(store: SIEMStore, limit: int) -> list[dict[str, Any]]:
    with store.connection() as db:
        ensure_decisions(db)
        rows = db.execute(
            f"""SELECT events.id, payload, status, note, decided_at
                FROM events LEFT JOIN help_us_decisions ON events.id = event_id
                WHERE {INCIDENT} ORDER BY events.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [
        {"id": event_id, **json.loads(payload), "decision": (
            {"status": status, "note": note, "decided_at": decided_at} if status else None
        )}
        for event_id, payload, status, note, decided_at in rows
    ]


def evidence(store: SIEMStore, event_id: int) -> dict[str, Any]:
    with store.connection() as db:
        row = db.execute(f"SELECT payload FROM events WHERE id = ? AND {INCIDENT}", (event_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Incidente inexistente.")
    return cast(dict[str, Any], json.loads(row[0]))


def decide(store: SIEMStore, event_id: int, status: str, note: str) -> dict[str, Any]:
    evidence(store, event_id)
    decided_at = datetime.now(timezone.utc).isoformat()
    with store.connection() as db:
        ensure_decisions(db)
        db.execute(
            """INSERT INTO help_us_decisions VALUES (?, ?, ?, ?)
               ON CONFLICT(event_id) DO UPDATE SET
                 status=excluded.status, note=excluded.note, decided_at=excluded.decided_at""",
            (event_id, status, note, decided_at),
        )
    return {"status": status, "note": note, "decided_at": decided_at}


def precedents(store: SIEMStore, event_id: int, event: dict[str, Any]) -> list[dict[str, Any]]:
    if not event.get("rule_id"):
        return []
    with store.connection() as db:
        ensure_decisions(db)
        rows = db.execute(
            """SELECT events.id, status, note FROM help_us_decisions
               JOIN events ON event_id = events.id
               WHERE events.id <> ? AND json_extract(payload, '$.source') = ?
                 AND json_extract(payload, '$.rule_id') = ?
               ORDER BY decided_at DESC LIMIT 3""",
            (event_id, event["source"], event["rule_id"]),
        ).fetchall()
    return [{"id": key, "status": status, "note": note} for key, status, note in rows]


def incident_checks(store: SIEMStore, event_id: int, reader: str | None = None, report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    with store.connection() as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS help_us_checks (
                event_id INTEGER NOT NULL, reader TEXT NOT NULL, report TEXT NOT NULL,
                PRIMARY KEY (event_id, reader)
            )"""
        )
        if report is not None:
            db.execute(
                """INSERT INTO help_us_checks VALUES (?, ?, ?)
                   ON CONFLICT(event_id, reader) DO UPDATE SET report=excluded.report
                   WHERE json_extract(excluded.report, '$.completed_at') >=
                         json_extract(help_us_checks.report, '$.completed_at')""",
                (event_id, reader, json.dumps(report, ensure_ascii=False)),
            )
        rows = db.execute(
            "SELECT report FROM help_us_checks WHERE event_id = ? ORDER BY reader", (event_id,),
        ).fetchall()
    return [json.loads(row[0]) for row in rows]
