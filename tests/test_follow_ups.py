import json

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from opspilot import api, cli
from opspilot.models import ActionItem, Incident
from opspilot.store import IncidentStore


def test_shift_handoff(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "store", IncidentStore(str(tmp_path / "queue.db")))
    monkeypatch.setenv("OPSPILOT_API_KEY", "test-key")
    api.store.create(
        Incident(
            title="Closed outage",
            status="resolved",
            action_items=[
                ActionItem(
                    description="Repair", owner=" Team A ", due_at="2001-01-01T05:00:00+05:00"
                ),
                ActionItem(description="Finished", status="done"),
            ],
        )
    )
    api.store.create(
        Incident(
            title="Active outage",
            action_items=[
                ActionItem(description="Review", owner="  "),
                ActionItem(description="Plan", owner="Team A", due_at="2099-01-01T00:00:00"),
            ],
        )
    )
    client = TestClient(api.app)
    assert client.get("/follow-ups").status_code == 401
    client.headers["X-API-Key"] = "test-key"
    data = client.get("/follow-ups?limit=1").json()
    assert data["total"] == 3
    assert data["overdue"] == data["unassigned"] == data["unscheduled"] == 1
    assert [item["description"] for item in data["items"]] == ["Repair"]
    assert client.get("/follow-ups?offset=2").json()["items"][0]["description"] == "Review"
    assert client.get("/follow-ups?unassigned=true").json()["total"] == 1
    for query in ("owner=a&unassigned=true", "limit=501", "offset=-1"):
        assert client.get("/follow-ups?" + query).status_code == 422

    def request(method, path, **kwargs):
        return client.request(method, path, **kwargs).json()

    monkeypatch.setattr(cli, "request", request)
    result = CliRunner().invoke(cli.app, ["follow-ups", "--owner", "team a", "--overdue"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["items"] == data["items"]


def test_backfill_and_mutations(tmp_path):
    import sqlite3

    path = str(tmp_path / "legacy.db")
    incident = Incident(title="Legacy", action_items=[ActionItem(description="Review")])
    with sqlite3.connect(path) as con:
        con.execute("CREATE TABLE incidents(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        con.execute("INSERT INTO incidents VALUES (?,?)", (incident.id, incident.model_dump_json()))
    store = IncidentStore(path)
    assert IncidentStore(path).follow_ups("", False, 10, 0)["total"] == 1
    incident.action_items[0] = ActionItem(description="Review", status="done")
    store.save(incident)
    assert store.follow_ups(None, False, 10, 0)["total"] == 0
    incident.action_items.append(ActionItem(description="Report"))
    store.save(incident)
    assert store.follow_ups(None, False, 10, 0)["total"] == 1
    store.delete(incident.id)
    assert store.follow_ups(None, False, 10, 0)["total"] == 0
