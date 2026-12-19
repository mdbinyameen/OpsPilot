"""Disposable-cluster integration; never run against a shared cluster."""
import json
import os
import subprocess
import time
import uuid

import pytest

from opspilot.containment import ContainmentRecord, ContainmentStore, ReversibleActions

pytestmark = pytest.mark.skipif(
    os.getenv("OPSPILOT_KIND_TEST") != "1",
    reason="requires explicitly opted-in disposable kind test cluster",
)


def test_real_deployment_scale_and_restore(tmp_path, monkeypatch):
    context = os.environ["OPSPILOT_KUBE_CONTEXT"]
    assert context.startswith("kind-opspilot-test"), "Only the dedicated test context is supported"
    namespace = "opspilot-test-" + uuid.uuid4().hex[:8]
    monkeypatch.setenv("OPSPILOT_KUBE_NAMESPACES", namespace)
    monkeypatch.setenv("OPSPILOT_ENABLE_LIVE", "true")
    monkeypatch.setenv("OPSPILOT_API_KEY", "test-only")
    def kubectl(*args, input=None):
        return subprocess.run(["kubectl", "--context", context, *args], input=input,
                              capture_output=True, text=True, check=True, timeout=60)
    kubectl("create", "namespace", namespace)
    try:
        kubectl("create", "deployment", "web", "--image=registry.k8s.io/pause:3.10", "-n", namespace)
        kubectl("scale", "deployment", "web", "--replicas=2", "-n", namespace)
        kubectl("rollout", "status", "deployment/web", "-n", namespace, "--timeout=60s")
        service = ReversibleActions(ContainmentStore(str(tmp_path / "actions.db")))
        record = service.prepare(ContainmentRecord(
            id="integration", incident_id="test", asset_id="web", action_type="k8s_scale",
            target_identifier=namespace+"/web", replicas=0, evidence_ids=["test"],
            justification="Disposable integration test", dry_run=False, ttl_minutes=1,
        ))
        active = service.approve(record.id, "test-human", record.plan_digest)
        assert active.status.value == "executed", active.execution_output
        kubectl("rollout", "status", "deployment/web", "-n", namespace, "--timeout=60s")
        assert service.observe(record.id)["desired_state_matches"]
        restored = service.sweep(active.rollback_due_at)[0]
        # Controller status writes may race a CAS patch; retry only if visible.
        for _ in range(5):
            if restored.status.value != "rollback_pending":
                break
            time.sleep(1)
            restored = service.rollback(record.id, "test-human")
        assert restored.status.value == "rolled_back", restored.execution_output
        kubectl("rollout", "status", "deployment/web", "-n", namespace, "--timeout=60s")
        deployment = json.loads(kubectl("get", "deployment", "web", "-n", namespace, "-o", "json").stdout)
        assert deployment["spec"]["replicas"] == 2
        assert service.observe(record.id)["replicas_ready"]
    finally:
        kubectl("delete", "namespace", namespace, "--wait=false")
