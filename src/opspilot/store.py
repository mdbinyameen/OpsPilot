from __future__ import annotations  # The `list` method hides the builtin before Python 3.14.

import json
from collections.abc import Callable
from threading import RLock

from .db import connect, is_postgres, prepare
from .models import Incident, utcnow


class IncidentStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        self._init_db()

    def _connect(self):
        return connect(self.database)

    def _init_db(self):
        prepare(self.database)
        with self._connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS incidents (\n                id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )

    def list(
        self,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Incident]:
        with self._lock, self._connect() as con:
            rows = con.execute("SELECT payload FROM incidents ORDER BY rowid DESC").fetchall()
        incidents = [Incident.model_validate(json.loads(r[0])) for r in rows]
        if status:
            incidents = [incident for incident in incidents if incident.status.value == status]
        if severity:
            incidents = [incident for incident in incidents if incident.severity == severity]
        return incidents[offset : offset + limit]

    def counts(self) -> list[tuple[str, int]]:
        with self._lock, self._connect() as con:
            return con.execute(
                "SELECT json_extract(payload, '$.status'), COUNT(*) FROM incidents GROUP BY 1 ORDER BY 1"
            ).fetchall()

    def open_actions(self):
        # Project only the fields needed for handoff, skipping large event histories.
        with self._lock, self._connect() as con:
            rows = con.execute("""
                SELECT i.id AS incident_id, json_extract(payload, '$.title') AS title,
                       json_extract(payload, '$.severity') AS severity,
                       json_extract(payload, '$.status') AS incident_status,
                       a.value AS action
                FROM incidents i, json_each(i.payload, '$.action_items') a
                WHERE json_extract(a.value, '$.status') = 'open'
            """).fetchall()
        names = ("incident_id", "title", "severity", "incident_status", "action")
        return [dict(zip(names, row)) for row in rows]

    def get(self, incident_id: str) -> Incident | None:
        with self._lock, self._connect() as con:
            row = con.execute("SELECT payload FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return Incident.model_validate(json.loads(row[0])) if row else None

    def create(self, incident: Incident) -> Incident:
        with self._lock, self._connect() as con:
            con.execute(
                "INSERT INTO incidents(id,payload) VALUES (?,?)",
                (incident.id, incident.model_dump_json()),
            )
        return incident

    def update(self, incident_id: str, change: Callable[[Incident], None]) -> Incident | None:
        """Read, change and save in one transaction so concurrent writers cannot lose data."""
        with self._lock, connect(self.database, write=True) as con:
            lock = " FOR UPDATE" if is_postgres(self.database) else ""
            row = con.execute(
                "SELECT payload FROM incidents WHERE id=?" + lock, (incident_id,)
            ).fetchone()
            if not row:
                return None
            incident = Incident.model_validate_json(row[0])
            change(incident)
            incident.updated_at = utcnow()
            con.execute(
                "UPDATE incidents SET payload=? WHERE id=?",
                (incident.model_dump_json(), incident.id),
            )
        return incident

    def delete(self, incident_id: str) -> bool:
        with self._lock, self._connect() as con:
            cur = con.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
        return cur.rowcount > 0
