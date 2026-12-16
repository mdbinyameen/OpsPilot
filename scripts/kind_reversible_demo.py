import json
import os
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone

import httpx

BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")
AGENT_HEADERS = {"X-API-Key": os.getenv("OPSPILOT_API_KEY", "agent-secret")}
APPROVER_HEADERS = {
    "X-API-Key": os.getenv("OPSPILOT_API_KEY", "agent-secret"),
    "X-Approver-Key": os.getenv("OPSPILOT_APPROVER_KEY", "human-secret"),
}


def request(method, path, payload=None, params=None, headers=None):
    response = httpx.request(
        method,
        BASE_URL + path,
        json=payload,
        params=params,
        headers=headers or AGENT_HEADERS,
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def kubectl(args):
    result = subprocess.run(
        ["kubectl", "--context", "kind-opspilot-phase1", *args],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


def ready_replicas():
    return int(kubectl([
        "get", "deployment", "checkout", "-n", "opspilot-demo",
        "-o", "jsonpath={.status.readyReplicas}",
    ]) or "0")


def test_main():
    kubectl(["create", "namespace", "opspilot-demo"]) if False else None
    assert ready_replicas() == 3

    incident = request("POST", "/incidents", {
        "title": "kind rollback verification", "severity": "high",
        "affected_services": ["checkout"],
    })
    request("POST", f"/incidents/{incident['id']}/events", {
        "source": "kind", "service": "checkout", "kind": "note",
        "message": "three replicas are ready", "severity": "info",
    })
    evidence = request("GET", f"/incidents/{incident['id']}/evidence")

    proposal = request("POST", "/containment/propose", {
        "incident_id": incident["id"],
        "asset_id": "checkout",
        "action_type": "k8s_scale_zero",
        "target_identifier": "opspilot-demo/checkout",
        "evidence_ids": [evidence[0]["fingerprint"]],
        "justification": "kind expiry verification",
        "ttl_minutes": 5,
        "dry_run": False,
    })
    approved = request("POST", f"/containment/{proposal['id']}/approve", {
        "approver": "kind-human",
        "execute_immediately": True,
        "force_live": True,
    }, headers=APPROVER_HEADERS)
    assert approved["status"] == "executed"
    assert ready_replicas() == 0

    database = os.getenv("OPSPILOT_DB", "/tmp/opspilot-phase1.db")
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT payload FROM containment WHERE id=?", (proposal["id"],)
        ).fetchone()
        record = json.loads(row[0])
        record["rollback_due_at"] = (
            datetime.now(timezone.utc) - timedelta(seconds=1)
        ).isoformat()
        connection.execute(
            "UPDATE containment SET payload=? WHERE id=?",
            (json.dumps(record), proposal["id"]),
        )

    swept = request("POST", "/containment/sweep-expired", headers=APPROVER_HEADERS)
    matching = next(item for item in swept["records"] if item["id"] == proposal["id"])
    assert matching["status"] == "rolled_back"
    assert matching["verification_output"]
    assert ready_replicas() == 3


def main():
    test_main()
    print(json.dumps({"result": "kind reversible rollback verified", "ready_replicas": 3}, indent=2))


if __name__ == "__main__":
    main()
