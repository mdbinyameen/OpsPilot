from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event

import pytest

from opspilot.containment import (
    MARKER,
    Conflict,
    ContainmentRecord,
    ContainmentStatus,
    ContainmentStore,
    DemoScaleProvider,
    KubernetesContainmentAdapter,
    ProviderUnavailable,
    ReversibleActions,
    utcnow,
)
from opspilot.db import is_postgres


@pytest.fixture
def service(database):
    return ReversibleActions(ContainmentStore(database))


def proposal(service, record_id="a", **kwargs):
    payload = dict(id=record_id, incident_id="i", asset_id="demo-web",
                   action_type="demo_scale", target_identifier="demo/web",
                   replicas=0, evidence_ids=["e"], justification="Test simulation",
                   ttl_minutes=1, dry_run=False)
    return service.prepare(ContainmentRecord(**(payload | kwargs)))


def approve(service, record):
    return service.approve(record.id, "human", record.plan_digest)


def test_preview_approval_expiry_and_audit(service):
    r = proposal(service)
    provider = DemoScaleProvider(service.store)
    assert r.rollback_payload["before"]["replicas"] == 3
    assert r.rollback_payload["after"] == 0
    assert r.rollback_payload["rollback"]["replicas"] == 3
    assert provider.read("demo/web")["replicas"] == 3
    with pytest.raises(Conflict):
        service.approve(r.id, "human", "bad")
    r = approve(service, r)
    assert r.status == ContainmentStatus.EXECUTED
    assert provider.read("demo/web")["replicas"] == 0
    assert not service.sweep(r.rollback_due_at - timedelta(seconds=1))
    # New service instance reads persisted state after restart.
    restarted = ReversibleActions(ContainmentStore(service.store.database))
    assert restarted.sweep(r.rollback_due_at)[0].status == ContainmentStatus.ROLLED_BACK
    assert not restarted.sweep(r.rollback_due_at)
    assert provider.read("demo/web")["replicas"] == 3
    assert [e["status"] for e in service.store.audit(r.id)] == [
        "pending_approval", "executing", "executed", "rolling_back", "rolling_back", "rolled_back"
    ]


def test_keep_extend_and_future_action(service):
    r = approve(service, proposal(service))
    extended = service.decide(r.id, "human", "extend", 5)
    assert extended.rollback_due_at == r.rollback_due_at + timedelta(minutes=5)
    assert not service.sweep(r.rollback_due_at)
    kept = service.decide(r.id, "human", "keep")
    assert kept.status == ContainmentStatus.KEPT and kept.rollback_due_at is None
    assert not service.sweep(utcnow() + timedelta(days=2))
    next_action = approve(service, proposal(service, "b", replicas=3))
    assert service.rollback(next_action.id, "human").status == ContainmentStatus.ROLLED_BACK
    assert DemoScaleProvider(service.store).read("demo/web")["marker"] == r.id


def test_reject_and_dry_run_never_mutate(service):
    record = proposal(service, dry_run=True)
    assert approve(service, record).status == ContainmentStatus.SIMULATED
    assert DemoScaleProvider(service.store).read("demo/web")["replicas"] == 3
    record = proposal(service, "b")
    assert service.decide(record.id, "human", "reject").status == ContainmentStatus.REJECTED
    with pytest.raises(Conflict):
        approve(service, record)


def test_stale_and_concurrent_approvals(service):
    r1, r2 = proposal(service), proposal(service, "b")
    def try_approve(record):
        try:
            return approve(service, record).status
        except Conflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(try_approve, [r1, r2]))
    assert results.count(ContainmentStatus.EXECUTED) == 1
    assert results.count("conflict") == 1


def test_deployment_drift_blocks_rollback(service):
    record = approve(service, proposal(service))
    provider = DemoScaleProvider(service.store)
    provider.change("demo/web", provider.read("demo/web"), 7, record.id)
    result = service.rollback(record.id, "human")
    assert result.status == ContainmentStatus.NEEDS_ATTENTION
    assert provider.read("demo/web")["replicas"] == 7
    assert not service.sweep(utcnow() + timedelta(days=1))


def test_spec_aba_drift_blocks_rollback(service):
    record = approve(service, proposal(service))
    provider = DemoScaleProvider(service.store)
    provider.change("demo/web", provider.read("demo/web"), 1, record.id)
    provider.change("demo/web", provider.read("demo/web"), 0, record.id)
    assert service.rollback(record.id, "human").status == ContainmentStatus.NEEDS_ATTENTION


def test_recovery_after_mutation_before_commit(service):
    r = proposal(service)
    r.status = ContainmentStatus.EXECUTING
    r.rollback_due_at = utcnow() + timedelta(minutes=5)
    service.store.save(r)
    DemoScaleProvider(service.store).change("demo/web", r.rollback_payload["before"], 0, r.id)
    restarted = ReversibleActions(ContainmentStore(service.store.database))
    assert restarted.sweep()[0].status == ContainmentStatus.ROLLED_BACK
    assert DemoScaleProvider(service.store).read("demo/web")["replicas"] == 3


def test_recovery_after_rollback_write_before_commit(service):
    r = approve(service, proposal(service))
    r.status = ContainmentStatus.ROLLING_BACK
    r.rollback_write_started = True
    service.store.save(r)
    provider = DemoScaleProvider(service.store)
    provider.change("demo/web", provider.read("demo/web"), 3, None)
    assert service.sweep()[0].status == ContainmentStatus.ROLLED_BACK


def test_transient_failure_retry(service, monkeypatch):
    r = approve(service, proposal(service))
    original_read = DemoScaleProvider.read
    def fail(*args):
        raise ProviderUnavailable("simulated outage")
    monkeypatch.setattr(DemoScaleProvider, "read", fail)
    result = service.sweep(r.rollback_due_at)[0]
    assert result.status == ContainmentStatus.ROLLBACK_PENDING
    assert not service.sweep(result.retry_at - timedelta(seconds=1))
    monkeypatch.setattr(DemoScaleProvider, "read", original_read)
    assert service.sweep(result.retry_at)[0].status == ContainmentStatus.ROLLED_BACK


def test_legacy_record_never_executes(service):
    r = proposal(service)
    r.plan_digest = None
    service.store.save(r)
    with pytest.raises(Conflict):
        approve(service, r)
    r.status = ContainmentStatus.EXECUTED
    service.store.save(r)
    assert service.sweep()[0].status == ContainmentStatus.NEEDS_ATTENTION


def test_live_requires_opt_in_and_target_allowlist(service, monkeypatch):
    monkeypatch.delenv("OPSPILOT_ENABLE_LIVE", raising=False)
    with pytest.raises(ValueError, match="opt-in"):
        proposal(service, action_type="k8s_scale")
    with pytest.raises(ValueError, match="protected"):
        proposal(service, target_identifier="kube-system/dns")
    with pytest.raises(ValueError, match="DNS"):
        proposal(service, target_identifier="demo/--all")
    with pytest.raises(ValueError, match="disabled"):
        proposal(service, action_type="k8s_quarantine_namespace")
    adapter = KubernetesContainmentAdapter(context="test", namespaces={"demo"})
    with pytest.raises(ValueError, match="allowed namespace"):
        adapter.read("production/web")


def test_kubernetes_patch_uses_uid_revision_and_replica_tests(monkeypatch):
    import json

    adapter = KubernetesContainmentAdapter(context="test", namespaces={"demo"})
    response = {"metadata":{"uid":"u", "resourceVersion":"42", "generation":2},
                "spec":{"replicas":3}, "status":{"readyReplicas":3}}
    calls = []
    def run(args):
        calls.append(args)
        if "patch" in args:
            response["metadata"]["annotations"] = {MARKER:"action"}
            response["spec"]["replicas"] = 0
        return response
    monkeypatch.setattr(adapter, "run", run)
    snapshot = adapter.read("demo/web")
    assert calls[0] == ["--context","test","--namespace","demo","get","deployment","web","-o","json","--show-managed-fields"]
    adapter.change("demo/web", snapshot, 0, "action")
    patch = json.loads(calls[1][calls[1].index("-p")+1])
    assert patch[:3] == [
        {"op":"test","path":"/metadata/uid","value":"u"},
        {"op":"test","path":"/metadata/resourceVersion","value":"42"},
        {"op":"test","path":"/spec/replicas","value":3},
    ]
    assert patch[-1]["value"] == {MARKER:"action"}


def test_single_worker_lease(service):
    import sqlite3

    if is_postgres(service.store.database):
        pytest.skip("PostgreSQL replicas are serialized per operation")

    with service.store.exclusive_service():
        with pytest.raises(sqlite3.OperationalError), service.store.exclusive_service():
            pass


def test_actual_api_worker_expires_persisted_action(service, monkeypatch):
    from fastapi.testclient import TestClient

    from opspilot import api

    monkeypatch.setattr(api, "containment_store", service.store)
    monkeypatch.setenv("OPSPILOT_SWEEP_SECONDS", "1")
    r = approve(service, proposal(service))
    r.rollback_due_at = utcnow() - timedelta(seconds=1)
    service.store.save(r)
    # Observe a real lifespan worker (not a direct sweep invocation).
    with TestClient(api.app) as client:
        for _ in range(30):
            if service.get(r.id).status == ContainmentStatus.ROLLED_BACK:
                break
            Event().wait(0.1)
        assert service.get(r.id).status == ContainmentStatus.ROLLED_BACK
        assert client.get("/health").json()["expiry_worker_healthy"]


@pytest.mark.parametrize("keeps_marker", [True, False])
def test_count_restored_by_another_controller_completes_the_rollback(service, keeps_marker):
    record = approve(service, proposal(service))
    provider = DemoScaleProvider(service.store)
    provider.change("demo/web", provider.read("demo/web"), 3, record.id if keeps_marker else None)
    assert service.rollback(record.id, "human").status == ContainmentStatus.ROLLED_BACK
    state = provider.read("demo/web")
    assert state["replicas"] == 3 and state["marker"] is None


@pytest.mark.parametrize("replicas,minimum,labels,target,refused", [
    (1, 2, {}, "web", True),
    (0, 2, {}, "web", False),
    (0, 0, {}, "web", True),
    (0, 1, {"scaledobject.keda.sh/name": "web"}, "web", True),
    (1, 2, {}, "other", False),
])
def test_autoscaler_conflicts(monkeypatch, replicas, minimum, labels, target, refused):
    adapter = KubernetesContainmentAdapter(context="test", namespaces={"shop"})
    autoscaler = {"metadata": {"name": "hpa", "labels": labels}, "spec": {
        "minReplicas": minimum, "scaleTargetRef": {"kind": "Deployment", "name": target}}}
    monkeypatch.setattr(adapter, "run", lambda args: {"items": [autoscaler]})
    if refused:
        with pytest.raises(Conflict):
            adapter.check_autoscaler("shop/web", replicas)
    else:
        adapter.check_autoscaler("shop/web", replicas)


@pytest.mark.parametrize("meta,expected", [
    ({"annotations": {"argocd.argoproj.io/tracking-id": "x"}}, "Argo CD"),
    ({"managedFields": [{"manager": "argocd-controller"}]}, "Argo CD"),
    ({"labels": {"kustomize.toolkit.fluxcd.io/name": "x"}}, "Flux"),
    ({"labels": {"app.kubernetes.io/instance": "helm"}}, None),
])
def test_gitops_detection(meta, expected):
    assert KubernetesContainmentAdapter.managed_by(meta) == expected
