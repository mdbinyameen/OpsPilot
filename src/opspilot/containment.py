import json
import re
import subprocess
from datetime import datetime, timezone
from enum import Enum
from threading import RLock

from pydantic import BaseModel, Field

from .db import connect, prepare


class ContainmentActionType(str, Enum):
    K8S_QUARANTINE_NAMESPACE = "k8s_quarantine_namespace"
    K8S_SCALE_ZERO = "k8s_scale_zero"


class ContainmentStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    EXECUTED = "executed"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"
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
    kube_context: str | None = None
    # False on records created before the background worker existed. Those need a human.
    auto_rollback: bool = False

    def can_roll_back(self, now: datetime) -> bool:
        if self.status == ContainmentStatus.EXECUTED:
            return True
        if self.rollback_due_at is None:
            return False
        if self.status == ContainmentStatus.EXECUTING:
            # Before the deadline the command may still be running. After it, the API crashed.
            return self.rollback_due_at <= now
        return self.status in {ContainmentStatus.FAILED, ContainmentStatus.ROLLBACK_FAILED}


PROTECTED_NAMESPACES = {
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "default",
    "opspilot",
}


def validate_guardrails(target: str) -> None:
    normalized = target.strip().lower()
    namespace = normalized.split("/", 1)[0] if "/" in normalized else normalized
    if namespace in PROTECTED_NAMESPACES:
        raise ValueError(f"Target matches protected namespace '{namespace}'")


_LABEL = r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?"
_NAMESPACE = re.compile(_LABEL)
_DEPLOYMENT = re.compile(rf"{_LABEL}(\.{_LABEL})*")


def parse_target(action_type: ContainmentActionType, target: str) -> tuple[str, str]:
    """Return (namespace, deployment). Strict names stop a target becoming a kubectl flag."""
    namespace, slash, deployment = target.strip().partition("/")
    if action_type == ContainmentActionType.K8S_SCALE_ZERO:
        if not slash:
            raise ValueError("Scale-zero target must use namespace/deployment")
        if len(deployment) > 253 or not _DEPLOYMENT.fullmatch(deployment):
            raise ValueError("Target deployment is not a valid Kubernetes name")
    elif slash:
        raise ValueError("Namespace quarantine target must be a namespace only")
    if not _NAMESPACE.fullmatch(namespace):
        raise ValueError("Target namespace is not a valid Kubernetes name")
    return namespace, deployment


class ContainmentStore:
    def __init__(self, database: str = "opspilot.db"):
        self.database = database
        self._lock = RLock()
        prepare(database)
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS containment (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
            """)

    def _connect(self):
        return connect(self.database)

    def create(self, record: ContainmentRecord) -> ContainmentRecord:
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO containment(id,payload) VALUES (?,?)",
                (record.id, record.model_dump_json()),
            )
        return record

    def list_records(self) -> list[ContainmentRecord]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM containment ORDER BY rowid DESC"
            ).fetchall()
            return [ContainmentRecord.model_validate_json(row[0]) for row in rows]

    def counts(self) -> list[tuple[str, bool, int]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT json_extract(payload, '$.status'), json_extract(payload, '$.dry_run'), COUNT(*) "
                "FROM containment GROUP BY 1, 2 ORDER BY 1, 2"
            ).fetchall()
        # SQLite returns 1 for a JSON true, PostgreSQL returns the text.
        return [(status, dry_run in (1, "true"), count) for status, dry_run, count in rows]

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
            if record.rollback_due_at is not None
            and record.rollback_due_at <= now
            and record.can_roll_back(now)
        ]

    def save(self, record: ContainmentRecord) -> ContainmentRecord:
        with self._lock, self._connect() as connection:
            connection.execute(
                "UPDATE containment SET payload=? WHERE id=?",
                (record.model_dump_json(), record.id),
            )
        return record

    def transition(self, record: ContainmentRecord, *expected: ContainmentStatus) -> bool:
        """Save only if the stored status is still one of `expected`."""
        marks = ",".join("?" * len(expected))
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                f"UPDATE containment SET payload=? WHERE id=? "
                f"AND json_extract(payload, '$.status') IN ({marks})",
                (record.model_dump_json(), record.id, *(status.value for status in expected)),
            )
        return cursor.rowcount == 1


class KubernetesContainmentAdapter:
    def __init__(self, kubectl: str = "kubectl"):
        self.kubectl = kubectl

    def run(
        self, args: list[str], input_text: str | None = None, timeout: int = 30
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.kubectl, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def execute(
        self, args: list[str], input_text: str | None = None, timeout: int = 30
    ) -> tuple[bool, str]:
        try:
            result = self.run(args, input_text=input_text, timeout=timeout)
        except OSError as exc:
            return False, f"Unable to start kubectl: {exc.strerror}"
        except subprocess.TimeoutExpired:
            return False, "kubectl timed out. Verify cluster state before retrying."
        if result.returncode != 0:
            return False, result.stderr.strip() or result.stdout.strip()
        return True, result.stdout.strip()

    def read(self, args: list[str]) -> str:
        success, output = self.execute(args)
        if not success:
            raise RuntimeError(output or "kubectl read failed")
        return output

    def current_context(self) -> str | None:
        # Reads the local kubeconfig only, so dry runs may call it without contacting a cluster.
        try:
            result = self.run(["config", "current-context"])
        except (OSError, subprocess.TimeoutExpired):
            return None
        # A nonzero exit means no kubeconfig, for example with in-cluster credentials.
        return result.stdout.strip() or None if result.returncode == 0 else None

    @staticmethod
    def _context(record: ContainmentRecord) -> list[str]:
        return ["--context", record.kube_context] if record.kube_context else []

    def replicas(self, record: ContainmentRecord) -> int:
        namespace, deployment = parse_target(record.action_type, record.target_identifier)
        output = self.read(
            [*self._context(record), "get", "deployment", deployment, "-n", namespace,
             "-o", "jsonpath={.spec.replicas}"]
        )
        try:
            return int(output)
        except ValueError as exc:
            raise RuntimeError("Could not determine replica count") from exc

    def scale_zero(self, record: ContainmentRecord) -> tuple[list[str], list[str], str]:
        validate_guardrails(record.target_identifier)
        namespace, deployment = parse_target(record.action_type, record.target_identifier)
        previous = self.replicas(record)
        if previous == 0:
            raise ValueError("Deployment is already at zero replicas")
        scale = [*self._context(record), "scale", "deployment", deployment, "-n", namespace]
        # --current-replicas makes kubectl refuse if someone changed the deployment meanwhile.
        return (
            [*scale, f"--current-replicas={previous}", "--replicas=0"],
            [*scale, "--current-replicas=0", f"--replicas={previous}"],
            f"previous_replicas={previous}",
        )

    def quarantine_namespace(self, record: ContainmentRecord) -> tuple[list[str], list[str], str]:
        validate_guardrails(record.target_identifier)
        namespace, _ = parse_target(record.action_type, record.target_identifier)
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
        context = self._context(record)
        return (
            [*context, "apply", "-f", "-"],
            [*context, "delete", "networkpolicy", policy_name, "-n", namespace,
             "--ignore-not-found"],
            manifest,
        )

    def plan(self, record: ContainmentRecord) -> dict:
        """Build the commands from current cluster state. Raises RuntimeError or ValueError."""
        if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
            execute, rollback, evidence = self.scale_zero(record)
            return {
                "execute_args": execute,
                "rollback_args": rollback,
                "evidence": evidence,
                "previous_replicas": int(evidence.partition("=")[2]),
            }
        execute, rollback, manifest = self.quarantine_namespace(record)
        return {"execute_args": execute, "execute_input": manifest, "rollback_args": rollback}

    def affected_pods(self, record: ContainmentRecord) -> int:
        if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
            return self.replicas(record)
        namespace, _ = parse_target(record.action_type, record.target_identifier)
        names = self.read([*self._context(record), "get", "pods", "-n", namespace, "-o", "name"])
        return len(names.splitlines())

    def in_force(self, record: ContainmentRecord) -> bool:
        """Read the cluster to see whether containment is present. Raises RuntimeError."""
        if record.action_type == ContainmentActionType.K8S_SCALE_ZERO:
            return self.replicas(record) == 0
        namespace, _ = parse_target(record.action_type, record.target_identifier)
        return bool(
            self.read(
                [*self._context(record), "get", "networkpolicy",
                 f"opspilot-quarantine-{record.id}", "-n", namespace,
                 "--ignore-not-found", "-o", "name"]
            )
        )

    def wait_ready(self, record: ContainmentRecord) -> tuple[bool, str]:
        namespace, deployment = parse_target(record.action_type, record.target_identifier)
        return self.execute(
            [*self._context(record), "rollout", "status", f"deployment/{deployment}",
             "-n", namespace, "--timeout=110s"],
            timeout=120,
        )

    def apply(self, record: ContainmentRecord) -> None:
        """Run the plan and set status from observed cluster state, not the exit code alone."""
        payload = record.rollback_payload
        _, output = self.execute(payload["execute_args"], payload.get("execute_input"))
        try:
            contained = self.in_force(record)
        except RuntimeError as exc:
            # The change may have landed, so keep the deadline and let rollback run.
            record.status = ContainmentStatus.FAILED
            record.execution_output = f"{output}\nOutcome unknown: {exc}".strip()
            return
        if contained:
            record.status = ContainmentStatus.EXECUTED
            note = "Verified: containment is present in the cluster."
            if record.action_type == ContainmentActionType.K8S_QUARANTINE_NAMESPACE:
                note += " Traffic is blocked only if the cluster network plugin enforces NetworkPolicy."
        else:
            record.status = ContainmentStatus.FAILED
            record.executed_at = record.rollback_due_at = None
            note = "Containment is not present in the cluster."
        record.execution_output = f"{output}\n{note}".strip()

    def restore(self, record: ContainmentRecord) -> tuple[bool, str]:
        """Undo containment and verify it. Safe to repeat."""
        payload = record.rollback_payload
        args = payload.get("rollback_args", [])
        if record.dry_run or not args:
            return True, "no infrastructure command was run"
        try:
            if record.action_type == ContainmentActionType.K8S_QUARANTINE_NAMESPACE:
                success, output = self.execute(args)
                if success and self.in_force(record):
                    return False, "NetworkPolicy is still present"
                return success, f"{output}\nVerified: NetworkPolicy is absent." if success else output
            previous = payload.get("previous_replicas")
            if previous is None:  # Record written before verification existed.
                success, output = self.execute(args)
                return success, f"{output}\nRecovery was not verified." if success else output
            if not payload.get("restored"):
                current = self.replicas(record)
                if current == 0:
                    success, output = self.execute(args)
                    # Another API replica may have restored it between the read and the command.
                    if not success and self.replicas(record) != previous:
                        return False, output
                elif current != previous:
                    return False, (
                        f"Deployment has {current} replicas, changed outside OpsPilot. "
                        f"Expected 0 or {previous}. Left unchanged."
                    )
                # An autoscaler may move the count from here, so a retry only checks readiness.
                payload["restored"] = True
            ready, output = self.wait_ready(record)
            if not ready:
                return False, f"Replicas restored to {previous} but not ready: {output}"
            return True, f"Verified: {previous} replicas restored and rollout is ready."
        except (RuntimeError, ValueError) as exc:
            return False, str(exc)
