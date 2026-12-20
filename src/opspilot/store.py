import json
import sqlite3
from datetime import timezone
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

            con.execute("BEGIN IMMEDIATE")
            if not con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='open_actions'"
            ).fetchone():
                con.execute("""CREATE TABLE open_actions (
                    incident_id TEXT NOT NULL, owner_key TEXT NOT NULL, due TEXT,
                    item TEXT NOT NULL)""")
                con.execute("CREATE INDEX action_incident ON open_actions(incident_id)")
                con.execute("CREATE INDEX action_due ON open_actions(due IS NULL, due)")
                con.execute(
                    "CREATE INDEX action_owner ON open_actions(owner_key, due IS NULL, due)"
                )
                for row in con.execute("SELECT payload FROM incidents"):
                    self._index_actions(con, Incident.model_validate_json(row["payload"]))

    @staticmethod
    def _index_actions(con, incident):
        con.execute("DELETE FROM open_actions WHERE incident_id=?", (incident.id,))
        for action in incident.action_items:
            if action.status.value != "open":
                continue
            due = action.due_at
            if due is not None:
                if due.tzinfo is None:
                    due = due.replace(tzinfo=timezone.utc)
                due = due.astimezone(timezone.utc).isoformat(timespec="microseconds")
            item = dict(
                incident_id=incident.id,
                title=incident.title,
                severity=incident.severity,
                incident_status=incident.status.value,
                **action.model_dump(mode="json"),
            )
            item["due_at"] = due
            con.execute(
                "INSERT INTO open_actions VALUES (?, ?, ?, ?)",
                (incident.id, action.owner.strip().casefold(), due, json.dumps(item)),
            )

    def follow_ups(self, owner_key, overdue, limit, offset):
        now = utcnow().isoformat(timespec="microseconds")
        predicates = []
        args = []
        if owner_key is not None:
            predicates.append("owner_key = ?")
            args.append(owner_key)
        if overdue:
            predicates.append("due < ?")
            args.append(now)
        where = " WHERE " + " AND ".join(predicates) if predicates else ""
        with self._lock, self._connect() as con:
            # Keep totals and page consistent during concurrent updates.
            con.execute("BEGIN")
            totals = con.execute(
                """
                SELECT count(*) AS total, count(CASE WHEN due < ? THEN 1 END) AS overdue,
                       count(CASE WHEN owner_key = '' THEN 1 END) AS unassigned,
                       count(*) - count(due) AS unscheduled FROM open_actions
            """
                + where,
                [now, *args],
            ).fetchone()
            rows = con.execute(
                "SELECT item, due < ? AS late, owner_key = '' AS missing FROM open_actions"
                + where
                + " ORDER BY due IS NULL, due, rowid LIMIT ? OFFSET ?",
                [now, *args, limit, offset],
            )
            items = [
                dict(
                    json.loads(row["item"]),
                    overdue=bool(row["late"]),
                    unassigned=bool(row["missing"]),
                )
                for row in rows
            ]
        return dict(totals, as_of=now, items=items)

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
            self._index_actions(con, incident)
        return incident

    def save(self, incident: Incident) -> Incident:
        incident.updated_at = utcnow()
        with self._lock, self._connect() as con:
            cur = con.execute(
                "UPDATE incidents SET payload=? WHERE id=?",
                (incident.model_dump_json(), incident.id),
            )
            if cur.rowcount:
                self._index_actions(con, incident)
        return incident

    def delete(self, incident_id: str) -> bool:
        with self._lock, self._connect() as con:
            cur = con.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
            con.execute("DELETE FROM open_actions WHERE incident_id=?", (incident_id,))
        return cur.rowcount > 0
