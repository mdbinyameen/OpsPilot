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


def test_real_incident_lifecycle_and_report(tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)

    created = client.post("/incidents", json={
        "title": "Checkout latency", "severity": "high", "affected_services": ["checkout"]
    })
    assert created.status_code == 201
    incident_id = created.json()["id"]

    event = client.post(f"/incidents/{incident_id}/events", json={
        "source": "prometheus", "service": "checkout", "kind": "alert",
        "message": "p99 exceeded 2 seconds", "severity": "critical"
    })
    assert event.status_code == 201

    report = client.get(f"/incidents/{incident_id}/report")
    assert report.status_code == 200
    assert report.json()["event_count"] == 1
    assert report.json()["affected_services"] == ["checkout"]

    resolved = client.patch(f"/incidents/{incident_id}", json={
        "status": "resolved", "summary": "Checkout capacity restored"
    })
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"


def test_missing_incident_is_not_reported_as_success(tmp_path):
    reset_api(tmp_path)
    client = TestClient(api.app)
    assert client.get("/incidents/not-real").status_code == 404
    assert client.post("/incidents/not-real/events", json={
        "source": "test", "service": "test", "message": "test"
    }).status_code == 404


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
    body = json.dumps({
        "source": "prometheus", "service": "checkout",
        "message": "P99 exceeded threshold", "severity": "error"
    }, separators=(",", ":"))
    signature = hmac.new(b"webhook-secret", body.encode(), hashlib.sha256).hexdigest()

    rejected = client.post(f"/incidents/{incident_id}/webhooks/events", content=body + " ", headers={
        "Content-Type": "application/json", "X-Webhook-Signature": f"sha256={signature}"
    })
    assert rejected.status_code in {401, 422}

    accepted = client.post(f"/incidents/{incident_id}/webhooks/events", content=body, headers={
        "Content-Type": "application/json", "X-Webhook-Signature": f"sha256={signature}"
    })
    assert accepted.status_code == 201
    assert accepted.json()["source"] == "prometheus"
    monkeypatch.delenv("OPSPILOT_WEBHOOK_SECRET")
