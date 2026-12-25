import hashlib
import json
import re
from datetime import datetime, timezone
from threading import RLock

from .db import connect, prepare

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


def _redact_values(value):
    # Redact before encoding so replacement patterns cannot consume JSON delimiters.
    if isinstance(value, dict):
        return {key: _redact_values(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_values(item) for item in value]
    return redact_text(value) if isinstance(value, str) else value


class EvidenceStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        prepare(database)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS evidence (\n                incident_id TEXT NOT NULL,\n                fingerprint TEXT NOT NULL,\n                payload TEXT NOT NULL,\n                PRIMARY KEY (incident_id, fingerprint)\n            )"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS audit (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                incident_id TEXT,\n                action TEXT NOT NULL,\n                actor TEXT NOT NULL,\n                payload TEXT NOT NULL,\n                occurred_at TEXT NOT NULL\n            )"
            )

    def _connect(self):
        return connect(self.database)

    def add_evidence(self, incident_id: str, raw: dict) -> dict:
        evidence = normalize_evidence(raw)
        fingerprint = evidence_fingerprint(evidence)
        with self._lock, self._connect() as connection:
            inserted = connection.execute(
                "INSERT INTO evidence(incident_id, fingerprint, payload) VALUES (?, ?, ?) "
                "ON CONFLICT(incident_id, fingerprint) DO NOTHING",
                (incident_id, fingerprint, json.dumps(evidence)),
            ).rowcount
        return {**evidence, "fingerprint": fingerprint, "deduplicated": not inserted}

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
            "payload": json.dumps(_redact_values(payload), sort_keys=True),
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO audit(incident_id, action, actor, payload, occurred_at) VALUES (?, ?, ?, ?, ?) RETURNING id",
                (
                    record["incident_id"],
                    record["action"],
                    record["actor"],
                    record["payload"],
                    record["occurred_at"],
                ),
            )
            record["id"] = cursor.fetchone()[0]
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
