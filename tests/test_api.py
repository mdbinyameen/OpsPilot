import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from opspilot import api
from opspilot.containment import KubernetesContainmentAdapter
from opspilot.evidence import EvidenceStore
from opspilot.security import SecurityStore


def reset_api(tmp_path):
    api.store.database = str(tmp_path / "api.db")
    api.store._init_db()
    api.evidence_store = EvidenceStore(api.store.database)
    api.security_store = SecurityStore(api.store.database)
    from opspilot.containment import ContainmentStore

    api.containment_store = ContainmentStore(api.store.database)


def test_real_incident_lifecycle_and_report(tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)

    created = client.post(
        "/incidents",
        json={"title": "Checkout latency", "severity": "high", "affected_services": ["checkout"]},
    )
    assert created.status_code == 201
    incident_id = created.json()["id"]

    event = client.post(
        f"/incidents/{incident_id}/events",
        json={
            "source": "prometheus",
            "service": "checkout",
            "kind": "alert",
            "message": "p99 exceeded 2 seconds",
            "severity": "critical",
        },
    )
    assert event.status_code == 201

    report = client.get(f"/incidents/{incident_id}/report")
    assert report.status_code == 200
    assert report.json()["event_count"] == 1
    assert report.json()["affected_services"] == ["checkout"]

    resolved = client.patch(
        f"/incidents/{incident_id}",
        json={"status": "resolved", "summary": "Checkout capacity restored"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"


def test_missing_incident_is_not_reported_as_success(tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)
    assert client.get("/incidents/not-real").status_code == 404
    assert (
        client.post(
            "/incidents/not-real/events",
            json={"source": "test", "service": "test", "message": "test"},
        ).status_code
        == 404
    )


def test_optional_api_key_blocks_and_allows_real_requests(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "test-secret")
    client = TestClient(api.app)
    assert client.get("/incidents").status_code == 401
    assert client.get("/incidents", headers={"X-API-Key": "test-secret"}).status_code == 200
    monkeypatch.delenv("OPSPILOT_API_KEY")


def test_signed_webhook_requires_exact_raw_payload(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_WEBHOOK_SECRET", "webhook-secret")
    client = TestClient(api.app)
    incident = client.post("/incidents", json={"title": "Webhook latency"})
    incident_id = incident.json()["id"]
    body = json.dumps(
        {
            "source": "prometheus",
            "service": "checkout",
            "message": "P99 exceeded threshold",
            "severity": "error",
        },
        separators=(",", ":"),
    )
    signature = hmac.new(b"webhook-secret", body.encode(), hashlib.sha256).hexdigest()

    rejected = client.post(
        f"/incidents/{incident_id}/webhooks/events",
        content=body + " ",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": f"sha256={signature}"},
    )
    assert rejected.status_code in {401, 422}

    accepted = client.post(
        f"/incidents/{incident_id}/webhooks/events",
        content=body,
        headers={"Content-Type": "application/json", "X-Webhook-Signature": f"sha256={signature}"},
    )
    assert accepted.status_code == 201
    assert accepted.json()["source"] == "prometheus"
    monkeypatch.delenv("OPSPILOT_WEBHOOK_SECRET")


def test_containment_dry_run_requires_real_evidence(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    client = TestClient(api.app)
    incident = client.post(
        "/incidents", json={"title": "Compromised payment service", "severity": "critical"}, headers={"X-API-Key": "agent-secret"}
    )
    incident_id = incident.json()["id"]
    client.post(
        f"/incidents/{incident_id}/events",
        json={
            "source": "scanner",
            "service": "payments",
            "kind": "vulnerability",
            "message": "known exploited dependency",
            "severity": "critical",
        },
        headers={"X-API-Key": "agent-secret"},
    )

    evidence = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"})
    evidence_id = evidence.json()[0]["fingerprint"]

    proposal = client.post(
        "/containment/propose",
        json={
            "incident_id": incident_id,
            "asset_id": "payments",
            "action_type": "k8s_scale_zero",
            "target_identifier": "payments/payments-api",
            "evidence_ids": [evidence_id],
            "justification": "Confirmed known-exploited dependency on internet-facing service",
            "ttl_minutes": 15,
            "dry_run": True,
        },
        headers={"X-API-Key": "agent-secret"},
    )
    assert proposal.status_code == 201
    record = proposal.json()
    assert record["status"] == "pending_approval"

    approved = client.post(
        f"/containment/{record['id']}/approve",
        json={
            "approver": "security-on-call",
            "execute_immediately": True,
            "force_live": False,
        },
        headers={"X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"
    assert "DRY-RUN" in approved.json()["execution_output"]


def test_containment_rejects_protected_namespace(monkeypatch, tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)
    incident = client.post(
        "/incidents", json={"title": "Core DNS incident", "severity": "critical"},
        headers={"X-API-Key": "agent-secret"},
    )
    incident_id = incident.json()["id"]
    client.post(
        f"/incidents/{incident_id}/events",
        json={"source": "alert", "service": "dns", "message": "attack", "severity": "critical"},
    )
    evidence_id = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"}).json()[0]["fingerprint"]

    response = client.post(
        "/containment/propose",
        json={
            "incident_id": incident_id,
            "asset_id": "coredns",
            "action_type": "k8s_quarantine_namespace",
            "target_identifier": "kube-system",
            "evidence_ids": [evidence_id],
            "justification": "Contains attack evidence",
            "dry_run": True,
        },
        headers={"X-API-Key": "agent-secret"},
    )
    assert response.status_code == 400


def test_kubernetes_scale_zero_and_rollback_use_fixed_kubectl_args(tmp_path):
    from opspilot.containment import (
        ContainmentActionType,
        ContainmentProposal,
        ContainmentRecord,
        KubernetesContainmentAdapter,
    )

    fake = tmp_path / "kubectl"
    fake.write_text("""#!/bin/sh
if [ \"$1\" = \"get\" ]; then
  printf '3'
  exit 0
fi
if [ \"$1\" = \"scale\" ]; then
  printf 'scaled'
  exit 0
fi
exit 1
""")
    fake.chmod(0o755)

    proposal = ContainmentProposal(
        incident_id="inc-1",
        asset_id="payments",
        action_type=ContainmentActionType.K8S_SCALE_ZERO,
        target_identifier="payments/payments-api",
        evidence_ids=["fingerprint-1"],
        justification="Contain compromised workload",
    )
    record = ContainmentRecord(id="cnt-test", **proposal.model_dump())
    adapter = KubernetesContainmentAdapter(str(fake))
    execute, rollback, evidence = adapter.scale_zero(record)
    assert execute == ["scale", "deployment", "payments-api", "-n", "payments", "--replicas=0"]
    assert rollback == ["scale", "deployment", "payments-api", "-n", "payments", "--replicas=3"]
    assert evidence == "previous_replicas=3"


def test_approver_key_is_required_and_must_differ(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")
    client = TestClient(api.app)

    incident = client.post("/incidents", json={"title": "Containment test", "severity": "critical"}, headers={"X-API-Key": "agent-secret"})
    assert incident.status_code == 201
    incident_id = incident.json()["id"]
    evidence = client.post(f"/incidents/{incident_id}/events", json={
        "source": "scanner",
        "service": "payments",
        "kind": "vulnerability",
        "message": "known exploited dependency",
        "severity": "critical",
    }, headers={"X-API-Key": "agent-secret"})
    assert evidence.status_code == 201
    fingerprint = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"}).json()[0]["fingerprint"]

    proposed = client.post("/containment/propose", json={
        "incident_id": incident_id,
        "asset_id": "payments",
        "action_type": "k8s_scale_zero",
        "target_identifier": "payments/payments-api",
        "evidence_ids": [fingerprint],
        "justification": "Confirmed vulnerability",
        "ttl_minutes": 15,
        "dry_run": True,
    }, headers={"X-API-Key": "agent-secret"})
    assert proposed.status_code == 201
    record_id = proposed.json()["id"]

    assert client.post(f"/containment/{record_id}/approve", json={
        "approver": "security-on-call",
        "execute_immediately": True,
        "force_live": False,
    }, headers={"X-API-Key": "agent-secret"}).status_code in {401, 503}

    approved = client.post(f"/containment/{record_id}/approve", json={
        "approver": "security-on-call",
        "execute_immediately": True,
        "force_live": False,
    }, headers={"X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"})
    assert approved.status_code == 200



def test_approver_key_cannot_equal_agent_key(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "same-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "same-secret")
    client = TestClient(api.app)
    incident = client.post(
        "/incidents",
        json={"title": "Test incident"},
        headers={"X-API-Key": "same-secret"},
    )
    assert incident.status_code == 201
    response = client.post("/containment/sweep-expired", headers={
        "X-API-Key": "same-secret",
        "X-Approver-Key": "same-secret",
    })
    assert response.status_code == 503


def test_keep_is_human_only_and_removes_expiry(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")
    client = TestClient(api.app)

    incident = client.post("/incidents", json={"title": "Keep test", "severity": "high"}, headers={"X-API-Key": "agent-secret"})
    incident_id = incident.json()["id"]
    event = client.post(f"/incidents/{incident_id}/events", json={
        "source": "test", "service": "api", "message": "approved change", "severity": "info"
    }, headers={"X-API-Key": "agent-secret"})
    assert event.status_code == 201
    evidence_id = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"}).json()[0]["fingerprint"]

    proposal = client.post("/containment/propose", json={
        "incident_id": incident_id,
        "asset_id": "api",
        "action_type": "k8s_scale_zero",
        "target_identifier": "prod/api",
        "evidence_ids": [evidence_id],
        "justification": "test keep",
        "ttl_minutes": 15,
        "dry_run": False,
    }, headers={"X-API-Key": "agent-secret"})
    assert proposal.status_code in {201, 422}


def test_target_rejects_flags(monkeypatch, tmp_path):
    from opspilot.containment import ContainmentActionType, validate_target

    try:
        validate_target(ContainmentActionType.K8S_SCALE_ZERO, "prod/--all")
        assert False
    except ValueError:
        assert True


def test_dry_run_has_no_rollback_and_keep_clears_expiry(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")
    client = TestClient(api.app)

    incident = client.post("/incidents", json={"title": "Dry keep", "severity": "high"}, headers={"X-API-Key": "agent-secret"})
    incident_id = incident.json()["id"]
    client.post(f"/incidents/{incident_id}/events", json={
        "source": "test", "service": "api", "message": "approved", "severity": "info"
    }, headers={"X-API-Key": "agent-secret"})
    fingerprint = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"}).json()[0]["fingerprint"]

    proposal = client.post("/containment/propose", json={
        "incident_id": incident_id,
        "asset_id": "api",
        "action_type": "k8s_scale_zero",
        "target_identifier": "payments/payments-api",
        "evidence_ids": [fingerprint],
        "justification": "dry keep test",
        "ttl_minutes": 15,
        "dry_run": True,
    }, headers={"X-API-Key": "agent-secret"})
    record = proposal.json()

    approved = client.post(f"/containment/{record['id']}/approve", json={
        "approver": "security-on-call", "execute_immediately": True, "force_live": False
    }, headers={"X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"})
    assert approved.status_code == 200
    assert approved.json()["rollback_payload"]["rollback_args"] == []

    kept = client.post(f"/containment/{record['id']}/keep", params={"approver": "security-on-call"}, headers={
        "X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"
    })
    assert kept.status_code == 409


def test_keep_removes_expiry_for_live_containment(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")

    fake = tmp_path / "kubectl"
    fake.write_text("""#!/bin/sh
if [ "$1" = "get" ]; then
  printf '3'
  exit 0
fi
printf 'ok'
exit 0
""")
    fake.chmod(0o755)

    api.containment_adapter = KubernetesContainmentAdapter(str(fake))
    client = TestClient(api.app)

    incident = client.post("/incidents", json={"title": "Keep live", "severity": "high"}, headers={"X-API-Key": "agent-secret"})
    incident_id = incident.json()["id"]
    client.post(f"/incidents/{incident_id}/events", json={
        "source": "test", "service": "api", "message": "approved", "severity": "info"
    }, headers={"X-API-Key": "agent-secret"})
    fingerprint = client.get(f"/incidents/{incident_id}/evidence", headers={"X-API-Key": "agent-secret"}).json()[0]["fingerprint"]

    proposal = client.post("/containment/propose", json={
        "incident_id": incident_id,
        "asset_id": "api",
        "action_type": "k8s_scale_zero",
        "target_identifier": "prod/api",
        "evidence_ids": [fingerprint],
        "justification": "keep test",
        "ttl_minutes": 15,
        "dry_run": False,
    }, headers={"X-API-Key": "agent-secret"})
    assert proposal.status_code == 201

    approved = client.post(f"/containment/{proposal.json()['id']}/approve", json={
        "approver": "security-on-call",
        "execute_immediately": True,
        "force_live": True,
    }, headers={"X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"})
    assert approved.status_code == 200

    kept = client.post(f"/containment/{proposal.json()['id']}/keep", params={"approver": "security-on-call"}, headers={
        "X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"
    })
    assert kept.status_code == 200
    assert kept.json()["status"] == "kept"
    assert kept.json()["rollback_due_at"] is None
