import hashlib
import hmac
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from queue import Queue
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from opspilot import api, cli, slack
from opspilot.containment import (
    IN_CLUSTER,
    MARKER,
    ContainmentStore,
    DemoScaleProvider,
    KubernetesContainmentAdapter,
)
from opspilot.evidence import EvidenceStore
from opspilot.models import Incident
from opspilot.store import IncidentStore


@pytest.fixture
def client(database, monkeypatch):
    monkeypatch.setattr(api, "store", IncidentStore(database))
    monkeypatch.setattr(api, "evidence_store", EvidenceStore(database))
    monkeypatch.setattr(api, "containment_store", ContainmentStore(database))
    monkeypatch.setattr(api, "worker_healthy", True)
    monkeypatch.setenv("OPSPILOT_API_KEY", "reader")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "operator")
    return TestClient(api.app, headers={"X-API-Key": "reader", "X-Approver-Key": "operator"})


@pytest.fixture
def cluster(monkeypatch):
    """An in-memory Deployment behind the real adapter. Only the kubectl process is replaced."""
    state = {"metadata": {"uid": "u", "resourceVersion": "1", "generation": 1},
             "spec": {"replicas": 3}, "status": {"readyReplicas": 3, "observedGeneration": 1}}

    def run(self, args):
        if "patch" in args:
            meta = state["metadata"]
            for change in json.loads(args[args.index("-p") + 1])[3:]:
                if change["path"] == "/spec/replicas":
                    state["spec"]["replicas"] = change["value"]
                elif change["op"] == "remove":
                    meta["annotations"] = {}
                else:
                    value = change["value"]
                    meta["annotations"] = value if isinstance(value, dict) else {MARKER: value}
            meta["resourceVersion"] = str(int(meta["resourceVersion"]) + 1)
            meta["generation"] += 1
        return json.loads(json.dumps(state))

    monkeypatch.setattr(KubernetesContainmentAdapter, "run", run)
    monkeypatch.setenv("OPSPILOT_ENABLE_LIVE", "true")
    monkeypatch.setenv("OPSPILOT_KUBE_CONTEXT", "test")
    monkeypatch.setenv("OPSPILOT_KUBE_NAMESPACES", "production,staging")
    return state


def propose(client, target="demo/web", action="demo_scale", **changes):
    incident = client.post("/incidents", json={"title": "Checkout delays"}).json()["id"]
    path = f"/incidents/{incident}"
    client.post(path + "/events", json={"source": "x", "service": "web", "message": "token=private-value"})
    for suffix in ("", "/report", "/report.md", "/audit", "/evidence"):
        assert "private-value" not in client.get(path + suffix).text
    evidence = client.get(path + "/evidence").json()[0]["fingerprint"]
    return client.post("/containment/propose", json={
        "incident_id": incident, "asset_id": "web", "action_type": action, "target_identifier": target,
        "evidence_ids": [evidence], "justification": "Isolate", "dry_run": False, **changes})


def approve(client, record, name="ops"):
    return client.post(f"/containment/{record['id']}/approve",
                       json={"approver": name, "plan_digest": record["plan_digest"]})


def expire(record):
    stored = api.containment_store.get(record["id"])
    stored.rollback_due_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    api.containment_store.save(stored)


def test_shared_key_records_the_claimed_name(client):
    record = propose(client).json()
    assert approve(client, record, name="").status_code == 422
    assert approve(client, record).json()["approved_by"] == "ops (shared key)"


def test_policies_gate_live_changes_but_never_rollback(client, cluster, tmp_path, monkeypatch):
    rule = tmp_path / "rule.yaml"
    rule.write_text("name: Rules\nlimits: {blast_radius: {max_resources: 2}}\n"
                    "restrictions: {namespace: {denied: [staging]}}")
    monkeypatch.setenv("OPSPILOT_POLICY_DIR", str(tmp_path))
    assert "denied" in propose(client, "staging/web", "k8s_scale").json()["detail"]
    record = propose(client, "production/web", "k8s_scale").json()
    denied = approve(client, record)
    assert denied.status_code == 403 and "affects 3 pods" in denied.json()["detail"]
    assert cluster["spec"]["replicas"] == 3
    log = client.get(f"/incidents/{record['incident_id']}/audit").json()
    assert log[-1]["action"] == "containment.policy_denied"

    rule.write_text("name: Rules\nrequirements: {production_approval: {}}")
    assert "signed in by name" in approve(client, record).json()["detail"]
    rule.write_text("broken: [")
    assert approve(client, record).status_code == 503
    rule.write_text("name: Rules\nlimits: {blast_radius: {max_resources: 3}}")
    assert approve(client, record).json()["status"] == "executed"
    assert cluster["spec"]["replicas"] == 0
    rule.write_text("broken: [")
    rolled_back = client.post(f"/containment/{record['id']}/rollback?operator=ops").json()
    assert rolled_back["status"] == "rolled_back" and cluster["spec"]["replicas"] == 3


def test_live_change_needs_a_healthy_worker(client, cluster, monkeypatch):
    record = propose(client, "production/web", "k8s_scale").json()
    monkeypatch.setattr(api, "worker_healthy", False)
    assert approve(client, record).status_code == 503


def test_in_cluster_credentials_use_no_context():
    adapter = KubernetesContainmentAdapter(context=IN_CLUSTER, namespaces={"shop"})
    assert adapter._args("shop/web") == ["--namespace", "shop", "deployment", "web"]


def test_two_replicas_never_execute_the_same_plan_twice(client):
    # Separate services share only the database, like two API processes on PostgreSQL.
    first, second = propose(client).json(), propose(client).json()
    services = [api.ReversibleActions(ContainmentStore(api.store.database)) for _ in range(2)]

    def run(pair):
        service, record = pair
        try:
            return service.approve(record["id"], "ops", record["plan_digest"]).status.value
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(2) as pool:
        results = sorted(pool.map(run, zip(services, (first, second))))
    if api.store.database.startswith("postgres"):
        assert results == ["conflict", "executed"]
    else:  # SQLite allows one process. Losing the race must still not change the target twice.
        assert results.count("executed") <= 1
    assert DemoScaleProvider(api.containment_store).read("demo/web")["revision"] in {"2", "3"}


def test_metrics_report_overdue_rollbacks(client):
    record = propose(client).json()
    approve(client, record)
    expire(record)
    text = client.get("/metrics").text
    assert 'opspilot_containments{status="executed",mode="live"} 1' in text
    assert "opspilot_containments_overdue 1" in text
    assert 'opspilot_incidents{status="open"} 1' in text
    assert client.get("/metrics", headers={"X-API-Key": "bad"}).status_code == 401
    assert client.get("/ready").is_success
    assert client.post("/containment/sweep-expired").json()["rolled_back"] == 1
    assert "opspilot_containments_overdue 0" in client.get("/metrics").text


def test_follow_ups_and_snapshots_share_the_database(client):
    incident = client.post("/incidents", json={"title": "Handoff \x00 null"}).json()["id"]
    items = [{"description": "Check", "owner": "ops"}, {"description": "Old", "status": "done"},
             {"description": "Late", "due_at": "2001-01-01T00:00:00Z"}]
    client.patch(f"/incidents/{incident}", json={"action_items": items})
    queue = client.get("/follow-ups").json()
    assert [i["description"] for i in queue["items"]] == ["Late", "Check"]
    assert (queue["total"], queue["overdue"], queue["unassigned"], queue["unscheduled"]) == (2, 1, 1, 1)
    from opspilot.monitor import check, current

    check(api.store.database, 60)
    assert current(api.store.database, 60)["monitor"]["state"] == "Running"


def slack_request(client, action, value, user="U1", secret="signing", age=0):
    payload = {"user": {"id": user}, "response_url": "https://hooks.slack.com/x",
               "actions": [{"action_id": action, "value": value}]}
    body = urlencode({"payload": json.dumps(payload)}).encode()
    stamp = str(int(time.time()) - age)
    mac = hmac.new(secret.encode(), f"v0:{stamp}:".encode() + body, hashlib.sha256).hexdigest()
    return client.post("/slack/actions", content=body, headers={
        "X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": "v0=" + mac})


def test_slack_approves_only_the_plan_shown_as_a_mapped_person(client, monkeypatch):
    replies = []
    monkeypatch.setattr(slack, "post", lambda url, body: replies.append(body))
    monkeypatch.setenv("OPSPILOT_SLACK_SIGNING_SECRET", "signing")
    monkeypatch.setenv("OPSPILOT_SLACK_APPROVERS", "U1=ana@example.com")
    record = propose(client).json()
    value = f"{record['id']}:{record['plan_digest']}"
    assert slack_request(client, "approve", value, secret="wrong").status_code == 401
    assert slack_request(client, "approve", value, age=600).status_code == 401
    slack_request(client, "approve", value, user="U2")
    assert "not an OpsPilot approver" in replies[-1]["text"]
    slack_request(client, "approve", record["id"] + ":" + "0" * 64)
    assert "exact prepared plan" in replies[-1]["text"]
    assert slack_request(client, "approve", value).is_success
    stored = client.get(f"/containment/{record['id']}").json()
    assert stored["status"] == "executed" and stored["approved_by"] == "ana@example.com"


def test_slack_notification_is_plain_text_with_buttons(client, monkeypatch):
    sent = Queue()
    monkeypatch.setattr(slack, "post", lambda url, body: sent.put(body))
    monkeypatch.setenv("OPSPILOT_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/x")
    monkeypatch.setenv("OPSPILOT_SLACK_SIGNING_SECRET", "signing")
    record = propose(client).json()
    section, actions = sent.get(timeout=5)["blocks"]
    assert section["text"]["type"] == "plain_text" and "3 to 0 replicas" in section["text"]["text"]
    assert [b["action_id"] for b in actions["elements"]] == ["approve", "reject"]
    assert actions["elements"][0]["value"].endswith(record["plan_digest"])


def test_backup_is_readable_private_and_never_overwrites(tmp_path, monkeypatch):
    source, target = tmp_path / "live.db", tmp_path / "copy.db"
    incident = IncidentStore(str(source)).create(Incident(title="Keep me"))
    monkeypatch.setenv("OPSPILOT_DB", str(source))
    assert CliRunner().invoke(cli.app, ["backup", str(target)]).exit_code == 0
    assert IncidentStore(str(target)).get(incident.id) == incident
    assert target.stat().st_mode & 0o077 == 0
    assert CliRunner().invoke(cli.app, ["backup", str(target)]).exit_code == 2


def test_serve_refuses_public_listener_without_authentication(tmp_path, monkeypatch):
    monkeypatch.delenv("OPSPILOT_API_KEY", raising=False)
    monkeypatch.setenv("OPSPILOT_DB", str(tmp_path / "empty.db"))
    assert CliRunner().invoke(cli.app, ["serve", "--host", "0.0.0.0"]).exit_code == 2


def test_cli_approval_and_offline_demo(client, monkeypatch):
    monkeypatch.setattr(cli, "request", lambda method, path, **kw: client.request(method, path, **kw).json())
    record = propose(client).json()
    result = CliRunner().invoke(cli.app, ["contain-approve", record["id"], "ops"], input="y\noperator\n")
    assert result.exit_code == 0, result.output
    result = CliRunner().invoke(cli.app, ["contain-extend", record["id"], "ops", "5"], input="operator\n")
    assert result.exit_code == 0 and '"status": "executed"' in result.output, result.output
    demo = CliRunner().invoke(cli.app, ["demo"], input="y\n")
    assert demo.exit_code == 0 and "rolled_back: 3 desired replicas" in demo.output
