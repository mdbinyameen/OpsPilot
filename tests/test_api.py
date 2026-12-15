from fastapi.testclient import TestClient
from opspilot import api


def test_incident_lifecycle(monkeypatch, tmp_path):
    api.store.database = str(tmp_path / "test.db")
    api.store._init_db()
    client = TestClient(api.app)
    created = client.post("/incidents", json={
        "title": "API latency spike", "severity": "high",
        "affected_services": ["gateway"]
    })
    assert created.status_code == 201
    incident_id = created.json()["id"]
    event = client.post(f"/incidents/{incident_id}/events", json={
        "source": "test", "service": "gateway", "message": "p99 increased",
        "severity": "error"
    })
    assert event.status_code == 201
    report = client.get(f"/incidents/{incident_id}/report")
    assert report.status_code == 200
    assert report.json()["event_count"] == 1
    assert client.patch(f"/incidents/{incident_id}", json={
        "status": "resolved"
    }).json()["status"] == "resolved"
    assert client.delete(f"/incidents/{incident_id}").status_code == 204


def test_missing_incident_returns_404():
    client = TestClient(api.app)
    assert client.get("/incidents/not-real").status_code == 404
