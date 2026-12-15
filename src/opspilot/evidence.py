import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

REDACTION_PATTERNS = (
    (re.compile("(?i)(bearer\\s+[A-Za-z0-9._~+/=-]+)"), "Bearer [REDACTED]"),
    (
        re.compile("(?i)((?:api[_-]?key|token|password|secret)\\s*[=:]\\s*)[^\\s,;]+"),
        "\\1[REDACTED]",
    ),
    (re.compile("(?<!\\w)(?:sk|pk)-[A-Za-z0-9_-]{8,}(?!\\w)"), "[REDACTED]"),
)


def redact_text(value: str) -> str:
    redacted = value
    for pattern, replacement in REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def evidence_fingerprint(event: dict) -> str:
    fields = (
        event.get("occurred_at", ""),
        event.get("source", ""),
        event.get("service", ""),
        event.get("kind", ""),
        event.get("message", ""),
        event.get("deployment_id", ""),
        event.get("external_ref", ""),
    )
    return hashlib.sha256("\n".join(str(field) for field in fields).encode("utf-8")).hexdigest()


def normalize_evidence(raw: dict) -> dict:
    message = redact_text(str(raw.get("message", "")))
    return {
        "occurred_at": raw.get("occurred_at") or datetime.now(timezone.utc).isoformat(),
        "source": str(raw.get("source", "unknown"))[:120],
        "service": str(raw.get("service", "unknown"))[:120],
        "kind": str(raw.get("kind", "observation"))[:80],
        "message": message[:5000],
        "severity": str(raw.get("severity", "info")),
        "deployment_id": raw.get("deployment_id"),
        "external_ref": raw.get("external_ref"),
        "captured_by": str(raw.get("captured_by", "agent"))[:120],
        "redacted": message != str(raw.get("message", "")),
    }


class EvidenceStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        Path(database).parent.mkdir(parents=True, exist_ok=True) if database != ":memory:" else None
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS evidence (\n                incident_id TEXT NOT NULL,\n                fingerprint TEXT NOT NULL,\n                payload TEXT NOT NULL,\n                PRIMARY KEY (incident_id, fingerprint)\n            )"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS audit (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                incident_id TEXT,\n                action TEXT NOT NULL,\n                actor TEXT NOT NULL,\n                payload TEXT NOT NULL,\n                occurred_at TEXT NOT NULL\n            )"
            )

    def _connect(self):
        connection = sqlite3.connect(self.database, check_same_thread=False)
        return connection

    def add_evidence(self, incident_id: str, raw: dict) -> dict:
        evidence = normalize_evidence(raw)
        fingerprint = evidence_fingerprint(evidence)
        with self._lock, self._connect() as connection:
            existed = connection.execute(
                "SELECT 1 FROM evidence WHERE incident_id=? AND fingerprint=?",
                (incident_id, fingerprint),
            ).fetchone()
            if not existed:
                connection.execute(
                    "INSERT INTO evidence(incident_id, fingerprint, payload) VALUES (?, ?, ?)",
                    (incident_id, fingerprint, json.dumps(evidence)),
                )
        return {**evidence, "fingerprint": fingerprint, "deduplicated": bool(existed)}

    def list_evidence(self, incident_id: str) -> list[dict]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT fingerprint, payload FROM evidence WHERE incident_id=? ORDER BY rowid",
                (incident_id,),
            ).fetchall()
        evidence = []
        for fingerprint, payload in rows:
            item = json.loads(payload)
            item["fingerprint"] = fingerprint
            evidence.append(item)
        return evidence

    def audit(self, incident_id: str | None, action: str, actor: str, payload: dict) -> dict:
        record = {
            "incident_id": incident_id,
            "action": action,
            "actor": actor,
            "payload": redact_text(json.dumps(payload, sort_keys=True)),
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO audit(incident_id, action, actor, payload, occurred_at) VALUES (?, ?, ?, ?, ?)",
                (
                    record["incident_id"],
                    record["action"],
                    record["actor"],
                    record["payload"],
                    record["occurred_at"],
                ),
            )
            record["id"] = cursor.lastrowid
        return record

    def audit_list(self, incident_id: str | None = None) -> list[dict]:
        with self._lock, self._connect() as connection:
            if incident_id:
                rows = connection.execute(
                    "SELECT id, incident_id, action, actor, payload, occurred_at FROM audit WHERE incident_id=? ORDER BY id",
                    (incident_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT id, incident_id, action, actor, payload, occurred_at FROM audit ORDER BY id"
                ).fetchall()
        return [
            {
                "id": row[0],
                "incident_id": row[1],
                "action": row[2],
                "actor": row[3],
                "payload": json.loads(row[4]) if row[4].startswith("{") else row[4],
                "occurred_at": row[5],
            }
            for row in rows
        ]
