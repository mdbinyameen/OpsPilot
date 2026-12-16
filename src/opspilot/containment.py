import json
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from threading import RLock

from pydantic import BaseModel, Field


class ContainmentActionType(str, Enum):
    K8S_QUARANTINE_NAMESPACE = "k8s_quarantine_namespace"
    K8S_SCALE_ZERO = "k8s_scale_zero"


class ContainmentStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    EXECUTED = "executed"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"
    KEPT = "kept"
    REJECTED = "rejected"
    FAILED = "failed"


class ContainmentProposal(BaseModel):
    incident_id: str
    asset_id: str
    action_type: ContainmentActionType
    target_identifier: str
    evidence_ids: list[str] = Field(min_length=1)
    justification: str = Field(min_length=1, max_length=3000)
    ttl_minutes: int = Field(default=60, ge=5, le=1440)
    dry_run: bool = True


class ContainmentRecord(ContainmentProposal):
    id: str
    status: ContainmentStatus = ContainmentStatus.PENDING_APPROVAL
    proposed_by: str = "mcp-agent"
    approved_by: str | None = None
    rollback_payload: dict = Field(default_factory=dict)
    execution_output: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    executed_at: datetime | None = None
    rollback_due_at: datetime | None = None
    verification_output: str | None = None
    kept_by: str | None = None
    kept_at: datetime | None = None


PROTECTED_NAMESPACES = {
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "default",
    "opspilot",
}


NAMESPACE_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
DEPLOYMENT_RE = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")


def validate_guardrails(target: str) -> None:
    normalized = target.strip().lower()
    namespace = normalized.split("/", 1)[0] if "/" in normalized else normalized
    if namespace in PROTECTED_NAMESPACES:
        raise ValueError(f"Target matches protected namespace '{namespace}'")


def validate_target(action_type: ContainmentActionType, target: str) -> tuple[str, str | None]:
    target = target.strip()
    validate_guardrails(target)
    namespace, separator, deployment = target.partition("/")
    if action_type == ContainmentActionType.K8S_SCALE_ZERO:
        if not separator:
            raise ValueError("Scale-zero target must use namespace/deployment")
        if not NAMESPACE_RE.fullmatch(namespace):
            raise ValueError("Namespace name is invalid")
        if not DEPLOYMENT_RE.fullmatch(deployment):
            raise ValueError("Deployment name is invalid")
        return namespace, deployment
    if separator:
        raise ValueError("Namespace quarantine target must be a namespace only")
    if not NAMESPACE_RE.fullmatch(namespace):
        raise ValueError("Namespace name is invalid")
    return namespace, None


class ContainmentStore:

    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        Path(database).parent.mkdir(parents=True, exist_ok=True) if database != ":memory:" else None
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS containment (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
            """)

    def _connect(self):
        return sqlite3.connect(self.database, check_same_thread=False)

    def create(self, record: ContainmentRecord) -> ContainmentRecord:
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO containment(id,payload) VALUES (?,?)",
                (record.id, record.model_dump_json()),
            )
        return record

    def get(self, record_id: str) -> ContainmentRecord | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM containment WHERE id=?",
                (record_id,),
            ).fetchone()
        return ContainmentRecord.model_validate_json(row[0]) if row else None

    def list_executable_due(self, now: datetime) -> list[ContainmentRecord]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT payload FROM containment").fetchall()
        records = [ContainmentRecord.model_validate_json(row[0]) for row in rows]
        return [
            record
            for record in records
            if record.status == ContainmentStatus.EXECUTED
            and record.rollback_due_at is not None
            and record.rollback_due_at <= now
        ]

    def save(self, record: ContainmentRecord) -> ContainmentRecord:
        with self._lock, self._connect() as connection:
            connection.execute(
                "UPDATE containment SET payload=? WHERE id=?",
                (record.model_dump_json(), record.id),
            )
        return record


class KubernetesContainmentAdapter:
    def __init__(self, kubectl: str = "kubectl"):
        self.kubectl = kubectl

    def run(self, args: list[str], input_text: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.kubectl, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def scale_zero(self, record: ContainmentRecord) -> tuple[list[str], list[str], str]:
        parts = record.target_identifier.strip().split("/", 1)
        if len(parts) != 2:
            raise ValueError("Scale-zero target must use namespace/deployment")
        namespace, deployment = parts
        validate_guardrails(record.target_identifier)

        result = self.run(
            [
                "get",
                "deployment",
                deployment,
                "-n",
                namespace,
                "-o",
                "jsonpath={.spec.replicas}",
            ]
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Could not read deployment replicas")
        try:
            previous_replicas = int(result.stdout.strip() or "1")
        except ValueError as exc:
            raise RuntimeError("Could not determine previous replica count") from exc

        execute = ["scale", "deployment", deployment, "-n", namespace, "--replicas=0"]
        rollback = [
            "scale",
            "deployment",
            deployment,
            "-n",
            namespace,
            f"--replicas={previous_replicas}",
        ]
        return execute, rollback, f"previous_replicas={previous_replicas}"

    def quarantine_namespace(self, record: ContainmentRecord) -> tuple[list[str], list[str], str]:
        namespace = record.target_identifier.strip()
        if "/" in namespace:
            raise ValueError("Namespace quarantine target must be a namespace only")
        validate_guardrails(namespace)

        policy_name = f"opspilot-quarantine-{record.id}"
        manifest = json.dumps(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": policy_name, "namespace": namespace},
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [],
                    "egress": [],
                },
            }
        )
        execute_args = ["apply", "-f", "-"]
        rollback_args = ["delete", "networkpolicy", policy_name, "-n", namespace]
        return execute_args, rollback_args, manifest

    def execute(self, args: list[str], input_text: str | None = None) -> tuple[bool, str]:
        result = self.run(args, input_text=input_text)
        if result.returncode != 0:
            return False, result.stderr.strip() or result.stdout.strip()
        return True, result.stdout.strip() or "Executed successfully"


    def verify_scale_ready(self, record: ContainmentRecord) -> tuple[bool, str]:
        namespace, separator, deployment = record.target_identifier.strip().partition("/")
        if not separator:
            return False, "Invalid scale-to-zero target"
        result = self.run([
            "rollout", "status", "deployment", deployment,
            "-n", namespace,
            "--timeout=30s",
        ])
        if result.returncode != 0:
            return False, result.stderr.strip() or result.stdout.strip()
        return True, result.stdout.strip() or "Rollout is complete"
