import json
import sqlite3
from pathlib import Path
from threading import RLock

from .models import Incident, utcnow


class IncidentStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        self._init_db()

    def _connect(self):
        con = sqlite3.connect(self.database, check_same_thread=False)
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self):
        Path(self.database).parent.mkdir(
            parents=True, exist_ok=True
        ) if self.database != ":memory:" else None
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
        incidents = [Incident.model_validate(json.loads(r["payload"])) for r in rows]
        if status:
            incidents = [incident for incident in incidents if incident.status.value == status]
        if severity:
            incidents = [incident for incident in incidents if incident.severity == severity]
        return incidents[offset : offset + limit]

    def get(self, incident_id: str) -> Incident | None:
        with self._lock, self._connect() as con:
            row = con.execute("SELECT payload FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return Incident.model_validate(json.loads(row["payload"])) if row else None

    def create(self, incident: Incident) -> Incident:
        with self._lock, self._connect() as con:
            con.execute(
                "INSERT INTO incidents(id,payload) VALUES (?,?)",
                (incident.id, incident.model_dump_json()),
            )
        return incident

    def save(self, incident: Incident) -> Incident:
        incident.updated_at = utcnow()
        with self._lock, self._connect() as con:
            con.execute(
                "UPDATE incidents SET payload=? WHERE id=?",
                (incident.model_dump_json(), incident.id),
            )
        return incident

    def delete(self, incident_id: str) -> bool:
        with self._lock, self._connect() as con:
            cur = con.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
        return cur.rowcount > 0
