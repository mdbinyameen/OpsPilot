"""Typed, reversible infrastructure changes. No agent-supplied commands."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Protocol

from pydantic import BaseModel, Field

from .auth import auth_store
from .db import OperationLock, connect, errors, is_postgres, prepare

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ContainmentActionType(str, Enum):
    K8S_QUARANTINE_NAMESPACE = "k8s_quarantine_namespace"  # legacy read-only
    K8S_SCALE_ZERO = "k8s_scale_zero"
    K8S_SCALE = "k8s_scale"
    DEMO_SCALE = "demo_scale"


class ContainmentStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"  # legacy read-only
    EXECUTING = "executing"
    EXECUTED = "executed"
    SIMULATED = "simulated"
    ROLLING_BACK = "rolling_back"
    ROLLBACK_PENDING = "rollback_pending"
    ROLLED_BACK = "rolled_back"
    KEPT = "kept"
    REJECTED = "rejected"
    FAILED = "failed"
    NEEDS_ATTENTION = "needs_attention"


class ContainmentProposal(BaseModel):
    incident_id: str
    asset_id: str
    action_type: ContainmentActionType
    target_identifier: str
    replicas: int = Field(default=0, ge=0, le=100)
    evidence_ids: list[str] = Field(min_length=1, max_length=100)
    justification: str = Field(min_length=1, max_length=3000)
    ttl_minutes: int = Field(default=15, ge=1, le=1440)
    dry_run: bool = True


class ContainmentRecord(ContainmentProposal):
    id: str
    status: ContainmentStatus = ContainmentStatus.PENDING_APPROVAL
    proposed_by: str = "agent"
    approved_by: str | None = None
    rollback_payload: dict = Field(default_factory=dict)
    plan_digest: str | None = None
    execution_output: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    executed_at: datetime | None = None
    rollback_due_at: datetime | None = None
    retry_at: datetime | None = None
    rollback_attempts: int = 0
    rollback_write_started: bool = False
    applied_state: dict | None = None
    restored_state: dict | None = None


PROTECTED_NAMESPACES = {"default", "kube-system", "kube-public", "kube-node-lease", "opspilot"}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
IN_CLUSTER = "in-cluster"
MARKER = "opspilot.io/reversible-action"
MARKER_PATH = "/metadata/annotations/opspilot.io~1reversible-action"


class Conflict(ValueError):
    """A stale or ambiguous state; do not overwrite it."""


class ProviderUnavailable(RuntimeError):
    """Provider error, possibly after a change was accepted."""


def validate_guardrails(target: str) -> None:
    parts = target.split("/")
    if parts[0] in PROTECTED_NAMESPACES:
        raise ValueError(f"Target matches protected namespace '{parts[0]}'")
    if len(parts) != 2 or not all(DNS_LABEL.fullmatch(part) for part in parts):
        raise ValueError("Target must be namespace/deployment using DNS labels")


def digest(record: ContainmentRecord) -> str:
    data = {**ContainmentProposal.model_validate(record.model_dump()).model_dump(mode="json"),
            "id": record.id, "plan": record.rollback_payload}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ContainmentStore:
    def __init__(self, database: str = "opspilot.db"):
        if database == ":memory:":
            raise ValueError("Reversible actions require a persistent database")
        self.database = database
        prepare(database)
        with self.connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS containment (id TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            connection.execute("""CREATE TABLE IF NOT EXISTS containment_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL,
                timestamp TEXT NOT NULL, actor TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS demo_targets (
                name TEXT PRIMARY KEY, replicas INTEGER NOT NULL, revision INTEGER NOT NULL,
                marker TEXT
            )""")
            connection.execute(
                "INSERT INTO demo_targets(name,replicas,revision,marker) "
                "VALUES ('demo/web', 3, 1, NULL) ON CONFLICT(name) DO NOTHING"
            )

    def connect(self):
        return connect(self.database)

    def counts(self) -> list[tuple[str, bool, int]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT json_extract(payload, '$.status'), json_extract(payload, '$.dry_run'), COUNT(*) "
                "FROM containment GROUP BY 1, 2 ORDER BY 1, 2"
            ).fetchall()
        # SQLite returns 1 for a JSON true, PostgreSQL returns the text.
        return [(status, dry_run in (1, "true"), count) for status, dry_run, count in rows]

    def _write(self, record: ContainmentRecord, actor: str, detail: str, create: bool = False):
        with self.connect() as connection:
            if create:
                connection.execute("INSERT INTO containment(id,payload) VALUES (?,?)", (record.id, record.model_dump_json()))
            else:
                connection.execute("UPDATE containment SET payload=? WHERE id=?", (record.model_dump_json(), record.id))
            connection.execute(
                "INSERT INTO containment_audit(record_id,timestamp,actor,status,detail) VALUES (?,?,?,?,?)",
                (record.id, utcnow().isoformat(), actor, record.status.value, detail),
            )
        return record

    def create(self, record: ContainmentRecord):
        return self._write(record, record.proposed_by, "Plan created", create=True)

    def save(self, record: ContainmentRecord, actor: str = "system", detail: str = "State updated"):
        return self._write(record, actor, detail)

    def get(self, record_id: str) -> ContainmentRecord | None:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM containment WHERE id=?", (record_id,)).fetchone()
        return ContainmentRecord.model_validate_json(row[0]) if row else None

    def list(self) -> list[ContainmentRecord]:
        with self.connect() as connection:
            rows = connection.execute("SELECT payload FROM containment ORDER BY rowid DESC").fetchall()
        return [ContainmentRecord.model_validate_json(row[0]) for row in rows]

    def audit(self, record_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT seq,record_id,timestamp,actor,status,detail FROM containment_audit "
                "WHERE record_id=? ORDER BY seq", (record_id,)
            ).fetchall()
        names = ("seq", "record_id", "timestamp", "actor", "status", "detail")
        return [dict(zip(names, row)) for row in rows]

    @contextmanager
    def exclusive_service(self):
        # Separate SQLite lock database, held for the API lifespan. A second
        # process cannot operate on this store; OS releases the lock on death.
        # PostgreSQL replicas are serialized per operation instead, by OperationLock.
        if is_postgres(self.database):
            yield
            return
        import sqlite3

        connection = sqlite3.connect(self.database + ".worker-lock", timeout=0)
        try:
            connection.execute("BEGIN EXCLUSIVE")
            yield
        finally:
            connection.close()


class ScaleProvider(Protocol):
    def read(self, target: str) -> dict: ...
    def change(self, target: str, snapshot: dict, replicas: int, marker: str | None) -> dict: ...
    def check_autoscaler(self, target: str, replicas: int) -> None: ...


class DemoScaleProvider:
    """Persistent simulation, never accesses any infrastructure."""
    def __init__(self, store: ContainmentStore):
        self.store = store

    def read(self, target: str) -> dict:
        with self.store.connect() as connection:
            row = connection.execute("SELECT replicas,revision,marker FROM demo_targets WHERE name=?", (target,)).fetchone()
        if row is None:
            raise ValueError("Demo target must be demo/web")
        return {"uid": target, "revision": str(row[1]), "replicas": row[0],
                "marker": row[2], "ready_replicas": row[0], "annotations_present": True}

    def check_autoscaler(self, target: str, replicas: int) -> None:
        pass

    def change(self, target: str, snapshot: dict, replicas: int, marker: str | None) -> dict:
        with self.store.connect() as connection:
            result = connection.execute(
                "UPDATE demo_targets SET replicas=?,revision=revision+1,marker=? WHERE name=? AND revision=? AND replicas=?",
                (replicas, marker, target, snapshot["revision"], snapshot["replicas"]),
            )
            if result.rowcount != 1:
                raise Conflict("Demo state changed since preview")
        return self.read(target)


class KubernetesContainmentAdapter:
    """Only typed Deployment replica patches; UID and resourceVersion CAS."""
    def __init__(self, kubectl: str = "kubectl", context: str | None = None,
                 namespaces: set[str] | None = None):
        self.kubectl = kubectl
        self.context = context
        self.namespaces = namespaces or set()

    def _args(self, target: str) -> list[str]:
        validate_guardrails(target)
        namespace, deployment = target.split("/")
        if not self.context or namespace not in self.namespaces:
            raise ValueError("Explicit Kubernetes context and allowed namespace required")
        # "in-cluster" uses the pod's service account, which has no kubeconfig context.
        selected = [] if self.context == IN_CLUSTER else ["--context", self.context]
        return [*selected, "--namespace", namespace, "deployment", deployment]

    def run(self, args: list[str]) -> dict:
        try:
            # With this flag kubectl ignores the pod's service account and tries localhost.
            limit = [] if self.context == IN_CLUSTER else ["--request-timeout=15s"]
            result = subprocess.run([self.kubectl, *limit, *args],
                                    capture_output=True, text=True, timeout=20, check=False)
            if result.returncode:
                logger.warning("kubectl failed: %s", result.stderr.strip()[:500])
                raise ProviderUnavailable("Kubernetes request failed; inspect cluster access and state")
            return json.loads(result.stdout)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            raise ProviderUnavailable("Kubernetes request unavailable or outcome uncertain") from exc

    @staticmethod
    def managed_by(meta: dict) -> str | None:
        labels, annotations = meta.get("labels") or {}, meta.get("annotations") or {}
        managers = {entry.get("manager", "") for entry in meta.get("managedFields") or []}
        if ("argocd.argoproj.io/tracking-id" in annotations or "argocd.argoproj.io/instance" in labels
                or any(name.startswith("argocd-") for name in managers)):
            return "Argo CD"
        if any(name.split("/")[0].endswith(".toolkit.fluxcd.io") for name in labels):
            return "Flux"
        return None

    def check_autoscaler(self, target: str, replicas: int) -> None:
        """Refuse a replica count that an autoscaler would override."""
        prefix = self._args(target)
        found = self.run([*prefix[:-2], "get", "horizontalpodautoscalers", "-o", "json"])
        for item in found.get("items", []):
            ref = item["spec"]["scaleTargetRef"]
            if ref.get("kind") != "Deployment" or ref.get("name") != prefix[-1]:
                continue
            name = item["metadata"]["name"]
            if "scaledobject.keda.sh/name" in (item["metadata"].get("labels") or {}):
                raise Conflict(f"KEDA controls this Deployment through autoscaler {name}; pause its ScaledObject instead")
            # Kubernetes pauses an autoscaler at zero replicas, unless it may scale to zero itself.
            if replicas or item["spec"].get("minReplicas") == 0:
                raise Conflict(f"Autoscaler {name} would override this replica count; change the autoscaler instead")

    @staticmethod
    def snapshot(obj: dict) -> dict:
        try:
            meta, spec = obj["metadata"], obj["spec"]
            uid, revision, replicas = meta["uid"], meta["resourceVersion"], spec["replicas"]
            if not uid or not revision or type(replicas) is not int or replicas < 0:
                raise ValueError("Invalid deployment state")
            annotations = meta.get("annotations") or {}
            status = obj.get("status", {})
            return {"uid": uid, "revision": revision, "replicas": replicas,
                    "managed_by": KubernetesContainmentAdapter.managed_by(meta),
                    "marker": annotations.get(MARKER), "annotations_present": "annotations" in meta and meta["annotations"] is not None,
                    "ready_replicas": status.get("readyReplicas", 0),
                    "observed_generation": status.get("observedGeneration"), "generation": meta.get("generation")}
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ProviderUnavailable("Incomplete Kubernetes deployment state") from exc

    def read(self, target: str) -> dict:
        prefix = self._args(target)
        return self.snapshot(self.run([*prefix[:-2], "get", *prefix[-2:], "-o", "json", "--show-managed-fields"]))

    def change(self, target: str, snapshot: dict, replicas: int, marker: str | None) -> dict:
        prefix = self._args(target)
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": snapshot["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": snapshot["revision"]},
            {"op": "test", "path": "/spec/replicas", "value": snapshot["replicas"]},
            {"op": "replace", "path": "/spec/replicas", "value": replicas},
        ]
        if marker is None:
            if snapshot["marker"] is not None:
                patch.append({"op": "remove", "path": MARKER_PATH})
        elif not snapshot["annotations_present"]:
            patch.append({"op": "add", "path": "/metadata/annotations", "value": {MARKER: marker}})
        else:
            patch.append({"op": "add", "path": MARKER_PATH, "value": marker})
        return self.snapshot(self.run([*prefix[:-2], "patch", *prefix[-2:], "--type=json",
                                       "-p", json.dumps(patch), "-o", "json"]))


ACTIVE = {ContainmentStatus.EXECUTING, ContainmentStatus.EXECUTED, ContainmentStatus.ROLLING_BACK,
          ContainmentStatus.ROLLBACK_PENDING, ContainmentStatus.NEEDS_ATTENTION}


class ReversibleActions:
    """Transitions are serialized; durable intent precedes I/O."""
    def __init__(self, store: ContainmentStore):
        self.store = store
        self.lock = OperationLock(store.database)

    def live_enabled(self) -> bool:
        return os.getenv("OPSPILOT_ENABLE_LIVE") == "true" and auth_store(self.store.database).required()

    def provider(self, record: ContainmentRecord) -> ScaleProvider:
        if record.action_type == ContainmentActionType.DEMO_SCALE:
            return DemoScaleProvider(self.store)
        context = os.getenv("OPSPILOT_KUBE_CONTEXT")
        namespaces = set(filter(None, (x.strip() for x in os.getenv("OPSPILOT_KUBE_NAMESPACES", "").split(","))))
        if record.plan_digest and record.rollback_payload.get("context") != context:
            raise Conflict("Kubernetes context changed since approval")
        return KubernetesContainmentAdapter(os.getenv("OPSPILOT_KUBECTL", "kubectl"), context, namespaces)

    def prepare(self, record: ContainmentRecord):
        validate_guardrails(record.target_identifier)
        if record.action_type == ContainmentActionType.K8S_QUARANTINE_NAMESPACE:
            raise ValueError("Namespace quarantine disabled: NetworkPolicies cannot guarantee isolation")
        if record.action_type == ContainmentActionType.K8S_SCALE_ZERO and record.replicas != 0:
            raise ValueError("k8s_scale_zero only accepts replicas=0")
        with self.lock():
            if record.action_type != ContainmentActionType.DEMO_SCALE and not record.dry_run:
                if not self.live_enabled():
                    raise ValueError("Live Kubernetes changes require explicit opt-in and authentication")
            # A no-cluster dry-run makes no claims about real previous state.
            if record.dry_run and record.action_type != ContainmentActionType.DEMO_SCALE:
                record.rollback_payload = {"mode": "preview_only", "before": None, "after": record.replicas,
                                           "note": "No cluster queried; no mutation or rollback will execute"}
            else:
                provider = self.provider(record)
                before = provider.read(record.target_identifier)
                if before["replicas"] == record.replicas:
                    raise ValueError("Target already has requested replica count")
                if before["marker"] is not None:
                    previous = self.store.get(before["marker"])
                    if not previous or previous.status != ContainmentStatus.KEPT:
                        raise Conflict("Target has an existing OpsPilot action marker")
                provider.check_autoscaler(record.target_identifier, record.replicas)
                warning = "Restores desired replica count, not application data or health"
                if before.get("managed_by"):
                    warning += f". {before['managed_by']} manages this Deployment and may undo the change early if Git sets replicas"
                record.rollback_payload = {
                    "version": 1, "mode": "simulation" if record.action_type == ContainmentActionType.DEMO_SCALE else "kubernetes",
                    "context": None if record.action_type == ContainmentActionType.DEMO_SCALE else os.getenv("OPSPILOT_KUBE_CONTEXT"),
                    "before": before, "after": record.replicas,
                    "rollback": {"replicas": before["replicas"], "marker": before["marker"]},
                    "warning": warning,
                }
            record.plan_digest = digest(record)
            return self.store.create(record)

    def get(self, record_id: str):
        record = self.store.get(record_id)
        if record is None:
            raise KeyError(record_id)
        return record

    def approve(self, record_id: str, actor: str, plan_digest: str):
        with self.lock():
            record = self.get(record_id)
            if record.status != ContainmentStatus.PENDING_APPROVAL or not record.plan_digest:
                raise Conflict("Only newly prepared pending actions may be approved")
            if plan_digest != record.plan_digest or digest(record) != record.plan_digest:
                raise Conflict("Approval must match the exact prepared plan digest")
            if utcnow() > record.created_at + timedelta(minutes=30):
                raise Conflict("Plan expired; create a fresh proposal")
            record.approved_by = actor
            if record.dry_run:
                record.status = ContainmentStatus.SIMULATED
                record.execution_output = "DRY-RUN: no resource changed"
                return self.store.save(record, actor, "Dry run acknowledged")
            if record.action_type != ContainmentActionType.DEMO_SCALE and not self.live_enabled():
                raise Conflict("Live execution disabled")
            plan = record.rollback_payload
            for other in self.store.list():
                if other.id != record.id and other.status in ACTIVE and (
                    other.target_identifier == record.target_identifier
                    and other.rollback_payload.get("mode") == plan.get("mode")
                    and other.rollback_payload.get("context") == plan.get("context")
                ):
                    raise Conflict("An active action already owns this target")
            provider = self.provider(record)
            current = provider.read(record.target_identifier)
            before = plan["before"]
            if any(current[k] != before[k] for k in ("uid", "revision", "replicas", "marker")):
                raise Conflict("Target changed since preview; create a fresh proposal")
            provider.check_autoscaler(record.target_identifier, plan["after"])
            record.status = ContainmentStatus.EXECUTING
            record.executed_at = utcnow()
            record.rollback_due_at = record.executed_at + timedelta(minutes=record.ttl_minutes)
            self.store.save(record, actor, "Approved exact plan; execution intent persisted")
            try:
                observed = provider.change(record.target_identifier, before, plan["after"], record.id)
                if not self.owned(record, observed):
                    raise ProviderUnavailable("Applied state not verified")
                record.status = ContainmentStatus.EXECUTED
                record.applied_state = observed
                record.execution_output = f"Desired replicas: {observed['replicas']}; ready replicas: {observed['ready_replicas']} (health not guaranteed)"
            except (ProviderUnavailable, Conflict, ValueError, *errors()) as exc:
                record.status = ContainmentStatus.ROLLBACK_PENDING
                record.rollback_due_at = utcnow()
                record.execution_output = f"Execution uncertain: {exc}"
            return self.store.save(record, actor, record.execution_output)

    @staticmethod
    def owned(record: ContainmentRecord, observed: dict) -> bool:
        plan = record.rollback_payload
        return (observed["uid"] == plan["before"]["uid"] and observed["marker"] == record.id
                and observed["replicas"] == plan["after"])

    def rollback(self, record_id: str, actor: str, *, now: datetime | None = None):
        with self.lock():
            record = self.get(record_id)
            if record.status not in ACTIVE:
                raise Conflict("Action is not eligible for rollback")
            if not record.plan_digest or record.dry_run or record.rollback_payload.get("version") != 1:
                record.status = ContainmentStatus.NEEDS_ATTENTION
                return self.store.save(record, actor, "Legacy or unverifiable action: manual recovery required")
            plan = record.rollback_payload
            previous_attempt = record.rollback_write_started
            record.status = ContainmentStatus.ROLLING_BACK
            record.rollback_attempts += 1
            self.store.save(record, actor, "Rollback intent persisted")
            try:
                provider = self.provider(record)
                observed = provider.read(record.target_identifier)
                before = plan["before"]
                if (previous_attempt or record.applied_state) and all(
                    observed[k] == before[k] for k in ("uid", "replicas", "marker")
                ):
                    # A previous rollback may have completed before the process
                    # died, or GitOps restored everything. Do not apply it twice.
                    restored = observed
                else:
                    # GitOps or a deploy may restore the count first. Then only the marker is left to remove.
                    already_restored = (observed["uid"] == before["uid"] and observed["marker"] == record.id
                                        and observed["replicas"] == before["replicas"])
                    if not already_restored and not self.owned(record, observed):
                        raise Conflict("Target identity, ownership or replica count changed; inspect manually")
                    if record.applied_state and not already_restored:
                        # Kubernetes resourceVersion changes for status updates;
                        # generation instead detects spec drift including ABA.
                        guard = "generation" if plan["mode"] == "kubernetes" else "revision"
                        if observed.get(guard) != record.applied_state.get(guard):
                            raise Conflict("Target changed after execution; inspect manually")
                    record.rollback_write_started = True
                    self.store.save(record, actor, "Verified rollback write intent persisted")
                    restored = provider.change(record.target_identifier, observed, before["replicas"], before["marker"])
                    if any(restored[k] != before[k] for k in ("uid", "replicas", "marker")):
                        raise Conflict("Rollback state could not be verified")
                record.restored_state = restored
                record.status = ContainmentStatus.ROLLED_BACK
                record.execution_output = f"Restored desired replicas: {restored['replicas']}; ready replicas: {restored['ready_replicas']} (health not guaranteed)"
                record.retry_at = None
            except (Conflict, ValueError) as exc:
                record.status = ContainmentStatus.NEEDS_ATTENTION
                record.execution_output = str(exc)
            except (ProviderUnavailable, *errors()) as exc:
                record.status = ContainmentStatus.ROLLBACK_PENDING if record.rollback_attempts < 10 else ContainmentStatus.NEEDS_ATTENTION
                record.retry_at = (now or utcnow()) + timedelta(seconds=min(300, 2 ** record.rollback_attempts))
                record.execution_output = f"Rollback not verified: {exc}"
            return self.store.save(record, actor, record.execution_output)

    def decide(self, record_id: str, actor: str, decision: str, minutes: int = 0):
        with self.lock():
            record = self.get(record_id)
            if decision == "reject":
                if record.status != ContainmentStatus.PENDING_APPROVAL:
                    raise Conflict("Only pending actions can be rejected")
                record.status = ContainmentStatus.REJECTED
            else:
                if record.status != ContainmentStatus.EXECUTED or not record.rollback_due_at or utcnow() >= record.rollback_due_at:
                    raise Conflict("Only active unexpired actions can be kept or extended")
                observed = self.provider(record).read(record.target_identifier)
                guard = "generation" if record.rollback_payload.get("mode") == "kubernetes" else "revision"
                if not self.owned(record, observed) or (
                    record.applied_state and observed.get(guard) != record.applied_state.get(guard)
                ):
                    raise Conflict("Target changed; cannot keep or extend")
                if decision == "keep":
                    record.status = ContainmentStatus.KEPT
                    record.rollback_due_at = None
                elif decision == "extend":
                    due = record.rollback_due_at + timedelta(minutes=minutes)
                    if due > record.executed_at + timedelta(hours=24):
                        raise Conflict("Total lease cannot exceed 24 hours")
                    record.rollback_due_at = due
                else:
                    raise ValueError("Unknown decision")
            return self.store.save(record, actor, f"Human decision: {decision}" + (f" by {minutes} minutes" if minutes else ""))

    def observe(self, record_id: str) -> dict:
        with self.lock():
            record = self.get(record_id)
            if record.rollback_payload.get("version") != 1:
                raise ValueError("No observable provider for this legacy or preview-only action")
            observed = self.provider(record).read(record.target_identifier)
            expected = (record.rollback_payload["before"]["replicas"]
                        if record.status in {ContainmentStatus.PENDING_APPROVAL, ContainmentStatus.REJECTED,
                                             ContainmentStatus.SIMULATED, ContainmentStatus.ROLLED_BACK,
                                             ContainmentStatus.ROLLBACK_PENDING, ContainmentStatus.ROLLING_BACK}
                        else record.rollback_payload["after"])
            matches = (observed["uid"] == record.rollback_payload["before"]["uid"]
                       and observed["replicas"] == expected)
            converged = matches and observed["ready_replicas"] == expected
            if record.rollback_payload["mode"] == "kubernetes":
                converged = converged and observed["generation"] == observed["observed_generation"]
            return {"target": record.target_identifier, "observed": observed,
                    "expected_replicas": expected, "desired_state_matches": matches,
                    "replicas_ready": converged,
                    "warning": "Replica readiness is not end-to-end application health"}

    def sweep(self, now: datetime | None = None) -> list[ContainmentRecord]:
        now = now or utcnow()
        results = []
        with self.lock():
            for record in self.store.list():
                # A persisted in-flight state means previous I/O may have
                # succeeded. Recover conservatively rather than reapply.
                due = record.status in {ContainmentStatus.EXECUTING, ContainmentStatus.ROLLING_BACK}
                due |= record.status == ContainmentStatus.EXECUTED and not record.plan_digest
                due |= (record.status == ContainmentStatus.EXECUTED and record.rollback_due_at is not None and record.rollback_due_at <= now)
                due |= (record.status == ContainmentStatus.ROLLBACK_PENDING and (record.retry_at is None or record.retry_at <= now))
                if due:
                    results.append(self.rollback(record.id, "expiry-worker", now=now))
        return results
