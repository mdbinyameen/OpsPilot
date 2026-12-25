import hashlib
import hmac
import json
import subprocess
import time
from datetime import datetime, timedelta, timezone
from queue import Queue
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from opspilot import api, cli, slack
from opspilot.containment import (
    ContainmentStatus,
    ContainmentStore,
    KubernetesContainmentAdapter,
    parse_target,
)
from opspilot.evidence import EvidenceStore
from opspilot.models import Incident
from opspilot.store import IncidentStore


@pytest.fixture
def client(database, monkeypatch):
    db = database
    monkeypatch.setattr(api, "store", IncidentStore(db))
    monkeypatch.setattr(api, "evidence_store", EvidenceStore(db))
    monkeypatch.setattr(api, "containment_store", ContainmentStore(db))
    monkeypatch.setenv("OPSPILOT_API_KEY", "reader")
    monkeypatch.setenv("OPSPILOT_APPROVER_KEY", "operator")
    return TestClient(api.app, headers={"X-API-Key": "reader"})


@pytest.fixture
def proposal(client, monkeypatch):
    def forbidden(*args):
        pytest.fail("Dry run touched the Kubernetes adapter")

    monkeypatch.setattr(api.containment_adapter, "execute", forbidden)
    monkeypatch.setattr(api.containment_adapter, "scale_zero", forbidden)
    incident = client.post("/incidents", json={"title": "Checkout delays"}).json()
    path = "/incidents/" + incident["id"]
    event = client.post(
        path + "/events",
        json={"source": "manual", "service": "checkout", "message": "alert token=private-value"},
    )
    assert event.status_code == 201
    for suffix in ("", "/report", "/report.md", "/audit", "/evidence"):
        response = client.get(path + suffix)
        assert response.is_success and "private-value" not in response.text
    fingerprint = client.get(path + "/evidence").json()[0]["fingerprint"]
    response = client.post(
        "/containment/propose",
        json={
            "incident_id": incident["id"],
            "asset_id": "checkout",
            "action_type": "k8s_scale_zero",
            "target_identifier": "staging/checkout",
            "evidence_ids": [fingerprint],
            "justification": "Review isolation plan",
            "dry_run": True,
        },
    )
    assert response.status_code == 201
    return "/containment/" + response.json()["id"]


def test_containment_queue_and_dry_run_transitions(client, proposal):
    assert client.get("/containment", headers={"X-API-Key": "invalid"}).status_code == 401
    (record,) = client.get("/containment").json()
    assert record["status"] == "pending_approval" and record["dry_run"]
    assert "rollback_payload" not in record and "execution_output" not in record
    assert client.post(proposal + "/approve", json={"approver": "ops"}).status_code == 401
    client.headers["X-Approver-Key"] = "operator"
    rollback = proposal + "/rollback?operator=ops"
    assert client.post(rollback).status_code == 409
    approved = client.post(proposal + "/approve", json={"approver": "ops"}).json()
    assert approved["dry_run"] and approved["status"] == "executed"
    assert client.post(proposal + "/approve", json={"approver": "ops"}).status_code == 409
    assert client.post(rollback).json()["status"] == "rolled_back"
    assert client.post(rollback).status_code == 409


def test_rollback_failure_is_recorded(client, proposal, monkeypatch, tmp_path):
    # Exercise the failure path with a missing executable. No cluster is contacted.
    record = api.containment_store.get(proposal.split("/")[-1])
    record.status = ContainmentStatus.EXECUTED
    record.dry_run = False
    record.rollback_payload = {"rollback_args": ["version"]}
    api.containment_store.save(record)
    monkeypatch.setattr(
        api, "containment_adapter", KubernetesContainmentAdapter(str(tmp_path / "missing"))
    )
    response = client.post(
        proposal + "/rollback?operator=ops", headers={"X-Approver-Key": "operator"}
    )
    assert response.json()["status"] == "rollback_failed"
    assert client.get(proposal).json()["status"] == "rollback_failed"


class Cluster(KubernetesContainmentAdapter):
    """In-memory deployment. It replaces the kubectl process, not the adapter logic."""

    def __init__(self, replicas=3):
        super().__init__()
        self.count, self.calls, self.down, self.ready = replicas, [], False, True

    def run(self, args, input_text=None, timeout=30):
        self.calls.append(args)
        code, out = 0, ""
        if self.down:
            code, out = 1, "connection refused"
        elif "current-context" in args:
            out = "test-cluster"
        elif "pods" in args:
            out = "pod/a\npod/b"
        elif "get" in args:
            out = str(self.count)
        elif "scale" in args:
            flags = dict(a.split("=") for a in args if a.startswith("--") and "=" in a)
            if int(flags["--current-replicas"]) != self.count:
                code, out = 1, "Expected replicas mismatch"
            else:
                self.count = int(flags["--replicas"])
        elif "rollout" in args and not self.ready:
            code, out = 1, "timed out waiting"
        return subprocess.CompletedProcess(args, code, out, out if code else "")


@pytest.fixture
def cluster(client, proposal, monkeypatch):
    # Depends on proposal, whose adapter forbids execution, then swaps in the cluster.
    cluster = Cluster()
    monkeypatch.setattr(api, "containment_adapter", cluster)
    client.headers["X-Approver-Key"] = "operator"
    return cluster


LIVE = {"approver": "ops", "force_live": True}


def expire(proposal, **changes):
    record = api.containment_store.get(proposal.split("/")[-1])
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    api.containment_store.save(record.model_copy(update={"rollback_due_at": past, **changes}))


def test_worker_restores_expired_containment(client, proposal, cluster, monkeypatch):
    monkeypatch.setenv("OPSPILOT_MONITOR_SECONDS", "0")
    record = client.post(proposal + "/approve", json=LIVE).json()
    assert record["status"] == "executed" and cluster.count == 0
    assert "Verified" in record["execution_output"]
    expire(proposal)
    with client:
        for _ in range(100):
            if client.get(proposal).json()["status"] == "rolled_back":
                break
            time.sleep(0.02)
        assert client.get("/health").json()["rollback_worker"] == "ok"
    assert client.get(proposal).json()["status"] == "rolled_back" and cluster.count == 3
    audit = client.get(f"/incidents/{record['incident_id']}/audit").json()
    actions = [row["action"] for row in audit if row["action"].startswith("containment")]
    assert actions == [f"containment.{x}" for x in ("propose", "approve", "execute", "rollback")]


def test_worker_leaves_records_from_older_versions_to_a_human(client, proposal, cluster):
    client.post(proposal + "/approve", json=LIVE)
    expire(proposal, auto_rollback=False)
    assert api.sweep_expired(automatic=True) == [] and cluster.count == 0
    assert client.post("/containment/sweep-expired").json()["rolled_back"] == 1


def test_failed_rollback_is_retried_until_ready(client, proposal, cluster):
    client.post(proposal + "/approve", json=LIVE)
    expire(proposal)
    cluster.down = True
    for _ in range(2):
        assert api.sweep_expired(True)[0].status == ContainmentStatus.ROLLBACK_FAILED
    assert client.get(proposal).json()["execution_output"].count("connection refused") == 1
    cluster.down, cluster.ready = False, False
    assert "not ready" in api.sweep_expired(True)[0].execution_output
    cluster.ready, cluster.count = True, 5  # An autoscaler moved it after the restore.
    assert api.sweep_expired(True)[0].status == ContainmentStatus.ROLLED_BACK
    assert cluster.count == 5


def test_rollback_does_not_overwrite_an_outside_change(client, proposal, cluster):
    client.post(proposal + "/approve", json=LIVE)
    cluster.count = 1
    record = client.post(proposal + "/rollback?operator=ops").json()
    assert record["status"] == "rollback_failed" and cluster.count == 1
    assert "changed outside OpsPilot" in record["execution_output"]


def test_unknown_outcome_keeps_its_rollback_deadline(client, proposal, cluster, monkeypatch):
    def lost_connection(*args, **kwargs):
        cluster.count, cluster.down = 0, True
        return False, "kubectl timed out"

    with monkeypatch.context() as patch:
        patch.setattr(cluster, "execute", lambda args, *rest, **kwargs: (
            lost_connection() if "scale" in args
            else KubernetesContainmentAdapter.execute(cluster, args, *rest, **kwargs)
        ))
        record = client.post(proposal + "/approve", json=LIVE).json()
    assert record["status"] == "failed" and record["rollback_due_at"]
    cluster.down = False
    assert client.post(proposal + "/rollback?operator=ops").json()["status"] == "rolled_back"
    assert cluster.count == 3


def test_concurrent_approval_executes_once(client, proposal, cluster):
    # The rival approval lands after this request has read the pending record.
    plan = cluster.plan

    def racing_plan(record):
        cluster.plan = plan
        assert client.post(proposal + "/approve", json=LIVE).status_code == 200
        return {"execute_args": ["scale"], "rollback_args": []}

    cluster.plan = racing_plan
    assert client.post(proposal + "/approve", json=LIVE).status_code == 409
    assert sum("scale" in call for call in cluster.calls) == 1


def test_in_flight_execution_cannot_be_rolled_back(client, proposal, cluster):
    client.post(proposal + "/approve", json=LIVE)
    record = api.containment_store.get(proposal.split("/")[-1])
    record.status = ContainmentStatus.EXECUTING
    api.containment_store.save(record)
    assert client.post(proposal + "/rollback?operator=ops").status_code == 409
    expire(proposal)  # Past its deadline it can only be a crashed API.
    assert api.sweep_expired(True)[0].status == ContainmentStatus.ROLLED_BACK


def test_rejected_proposal_cannot_be_approved(client, proposal):
    assert client.post(proposal + "/reject?operator=ops").status_code == 401
    client.headers["X-Approver-Key"] = "operator"
    assert client.post(proposal + "/reject?operator=ops").json()["status"] == "rejected"
    assert client.post(proposal + "/approve", json=LIVE).status_code == 409


@pytest.mark.parametrize("target", ["staging/-lapp=web", "staging/--all", "-A/web", "staging/a/b", "staging"])
def test_targets_cannot_become_kubectl_flags(target):
    with pytest.raises(ValueError):
        parse_target("k8s_scale_zero", target)


def test_serve_refuses_public_listener_without_key(monkeypatch):
    monkeypatch.delenv("OPSPILOT_API_KEY", raising=False)
    result = CliRunner().invoke(cli.app, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code == 2


def test_policies_gate_approval_but_never_rollback(client, proposal, cluster, tmp_path, monkeypatch):
    rule = tmp_path / "rule.yaml"
    rule.write_text("name: Small\nlimits: {blast_radius: {max_resources: 2}}")
    monkeypatch.setenv("OPSPILOT_POLICY_DIR", str(tmp_path))
    denied = client.post(proposal + "/approve", json=LIVE)
    assert denied.status_code == 403 and "affects 3 pods" in denied.json()["detail"]
    assert cluster.count == 3 and client.get(proposal).json()["status"] == "pending_approval"
    incident = client.get(proposal).json()["incident_id"]
    assert client.get(f"/incidents/{incident}/audit").json()[-1]["action"] == "containment.policy_denied"

    rule.write_text("name: Small\nlimits: {blast_radius: {max_resources: 3}}")
    assert client.post(proposal + "/approve", json=LIVE).json()["status"] == "executed"
    rule.write_text("broken: [")
    assert client.post(proposal + "/rollback?operator=ops").json()["status"] == "rolled_back"
    assert cluster.count == 3


def test_broken_policy_blocks_approval(client, proposal, cluster, tmp_path, monkeypatch):
    (tmp_path / "rule.yaml").write_text("broken: [")
    monkeypatch.setenv("OPSPILOT_POLICY_DIR", str(tmp_path))
    assert client.post(proposal + "/approve", json=LIVE).status_code == 503
    assert cluster.count == 3


def test_metrics_report_overdue_rollbacks(client, proposal, cluster):
    client.post(proposal + "/approve", json=LIVE)
    expire(proposal)
    text = client.get("/metrics").text
    assert 'opspilot_containments{status="executed",mode="live"} 1' in text
    assert "opspilot_containments_overdue 1" in text
    assert 'opspilot_incidents{status="open"} 1' in text
    assert client.get("/metrics", headers={"X-API-Key": "bad"}).status_code == 401
    assert client.get("/ready").is_success


def test_follow_ups_and_snapshots_share_the_database(client):
    incident = client.post("/incidents", json={"title": "Handoff \x00 null"}).json()["id"]
    items = [{"description": "Check", "owner": "ops"}, {"description": "Old", "status": "done"}]
    client.patch(f"/incidents/{incident}", json={"action_items": items})
    assert [i["description"] for i in client.get("/follow-ups").json()["items"]] == ["Check"]
    from opspilot.monitor import check, current

    check(api.store.database, 60)
    assert current(api.store.database, 60)["monitor"]["state"] == "Running"


def slack_request(client, action, record_id, user="U1", secret="signing", age=0):
    payload = {"user": {"id": user}, "response_url": "https://hooks.slack.com/x",
               "actions": [{"action_id": action, "value": record_id}]}
    body = urlencode({"payload": json.dumps(payload)}).encode()
    stamp = str(int(time.time()) - age)
    mac = hmac.new(secret.encode(), f"v0:{stamp}:".encode() + body, hashlib.sha256).hexdigest()
    return client.post("/slack/actions", content=body, headers={
        "X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": "v0=" + mac})


def test_slack_buttons_approve_as_a_mapped_person(client, proposal, cluster, monkeypatch):
    replies = []
    monkeypatch.setattr(slack, "post", lambda url, body: replies.append(body))
    monkeypatch.setenv("OPSPILOT_SLACK_SIGNING_SECRET", "signing")
    monkeypatch.setenv("OPSPILOT_SLACK_APPROVERS", "U1=ana@example.com")
    record_id = proposal.split("/")[-1]
    assert slack_request(client, "approve_live", record_id, secret="wrong").status_code == 401
    assert slack_request(client, "approve_live", record_id, age=600).status_code == 401
    slack_request(client, "approve_live", record_id, user="U2")
    assert "not an OpsPilot approver" in replies[-1]["text"] and cluster.count == 3
    assert slack_request(client, "approve_live", record_id).is_success
    record = client.get(proposal).json()
    assert record["status"] == "executed" and record["approved_by"] == "ana@example.com"
    slack_request(client, "approve_live", record_id)
    assert "not pending" in replies[-1]["text"]


def test_slack_notification_is_plain_text_with_buttons(client, proposal, cluster, monkeypatch):
    sent = Queue()
    monkeypatch.setattr(slack, "post", lambda url, body: sent.put(body))
    monkeypatch.setenv("OPSPILOT_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/x")
    monkeypatch.setenv("OPSPILOT_SLACK_SIGNING_SECRET", "signing")
    record = api.containment_store.get(proposal.split("/")[-1])
    slack.notify(record, "propose", "agent")
    section, actions = sent.get(timeout=5)["blocks"]
    assert section["text"]["type"] == "plain_text" and "staging/checkout" in section["text"]["text"]
    assert [b["action_id"] for b in actions["elements"]] == ["approve_live", "approve_dry_run", "reject"]


def test_backup_is_readable_private_and_never_overwrites(tmp_path, monkeypatch):
    source, target = tmp_path / "live.db", tmp_path / "copy.db"
    incident = IncidentStore(str(source)).create(Incident(title="Keep me"))
    monkeypatch.setenv("OPSPILOT_DB", str(source))
    assert CliRunner().invoke(cli.app, ["backup", str(target)]).exit_code == 0
    assert IncidentStore(str(target)).get(incident.id) == incident
    assert target.stat().st_mode & 0o077 == 0
    assert CliRunner().invoke(cli.app, ["backup", str(target)]).exit_code == 2


def test_losing_a_rollback_race_is_not_a_failure(client, proposal, cluster, monkeypatch):
    client.post(proposal + "/approve", json=LIVE)
    execute = cluster.execute

    def other_replica_wins(args, *rest, **kwargs):
        if "scale" in args:
            cluster.count = 3
        return execute(args, *rest, **kwargs)

    monkeypatch.setattr(cluster, "execute", other_replica_wins)
    assert client.post(proposal + "/rollback?operator=ops").json()["status"] == "rolled_back"
