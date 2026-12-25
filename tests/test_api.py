import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from opspilot import api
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
            "plan_digest": record["plan_digest"],
        },
        headers={"X-API-Key": "agent-secret", "X-Approver-Key": "human-secret"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "simulated"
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
    assert response.status_code == 422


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
        "plan_digest": proposed.json()["plan_digest"],
    }, headers={"X-API-Key": "agent-secret"}).status_code in {401, 503}

    approved = client.post(f"/containment/{record_id}/approve", json={
        "approver": "security-on-call",
        "execute_immediately": True,
        "force_live": False,
        "plan_digest": proposed.json()["plan_digest"],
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


def test_full_demo_action_api(monkeypatch, tmp_path):
    reset_api(tmp_path)
    monkeypatch.setenv("OPSPILOT_API_KEY", "agent-secret")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "human-secret")
    client = TestClient(api.app)
    agent = {"X-API-Key": "agent-secret"}
    human = {**agent, "X-Approver-Key": "human-secret"}
    incident = client.post("/incidents", json={"title":"Demo"}, headers=agent).json()
    incident_id = incident["id"]
    client.post(f"/incidents/{incident_id}/events", json={"source":"demo","service":"web","message":"Simulated evidence"}, headers=agent)
    fingerprint = client.get(f"/incidents/{incident_id}/evidence", headers=agent).json()[0]["fingerprint"]
    payload = {"incident_id":incident_id, "asset_id":"demo-web", "action_type":"demo_scale",
               "target_identifier":"demo/web", "replicas":0, "ttl_minutes":1,
               "justification":"Simulated maintenance", "dry_run":False, "evidence_ids":[fingerprint,"fake"]}
    assert client.post("/containment/propose", json=payload, headers=agent).status_code == 422
    payload["evidence_ids"] = [fingerprint]
    r = client.post("/containment/propose", json=payload, headers=agent).json()
    path = f"/containment/{r['id']}"
    approval = {"approver":"on-call", "plan_digest":r["plan_digest"]}
    assert client.post(path+"/approve", json=approval, headers=agent).status_code == 401
    assert client.post(path+"/approve", json={**approval,"force_live":True}, headers=human).status_code == 422
    assert client.post(path+"/approve", json={**approval,"plan_digest":"f"*64}, headers=human).status_code == 409
    assert client.post(path+"/approve", json=approval, headers=human).json()["status"] == "executed"
    assert client.post(path+"/keep", json={"operator":"on-call"}, headers=agent).status_code == 401
    assert client.post(path+"/extend", json={"operator":"on-call","minutes":5}, headers=human).status_code == 200
    assert client.post(path+"/rollback", params={"operator":"on-call"}, headers=human).json()["status"] == "rolled_back"
    assert client.get(path+"/audit", headers=agent).json()[-1]["status"] == "rolled_back"


def test_dashboard_updates_reach_reports_and_audit(tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)
    item = client.post("/incidents", json={"title": "Queue timeout"}).json()
    path = "/incidents/" + item["id"]
    changes = {
        "status": "monitoring",
        "summary": "Queue drained",
        "owner": "platform",
        "action_items": [{"description": "Review retries", "owner": "payments", "status": "done"}],
    }
    updated = client.patch(path, json=changes)
    assert updated.is_success
    assert updated.json()["action_items"] == client.get(path).json()["action_items"]
    assert client.patch(path, json={"status": None}).status_code == 422
    report = client.get(path + "/report").json()
    assert report["action_items"][0]["status"] == "done"
    assert report["owner"] == "platform"
    markdown = client.get(path + "/report.md").text
    assert "[x] Review retries (payments)" in markdown
    assert "Queue drained" in markdown
    assert client.get(path + "/audit").json()[-1]["action"] == "incident.update"
