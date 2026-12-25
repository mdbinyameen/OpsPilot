import asyncio
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import uvicorn
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from opspilot import api
from opspilot.environment import initialize
from opspilot.mcp_inventory import HostInventory, records
from opspilot.monitor import analyze, current, watch


def test_host_dependencies_are_scoped_and_cyclic_paths_terminate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("OPSPILOT_DB", str(tmp_path / "state.db"))
    batch = HostInventory(
        server="catalog",
        tool="list_services",
        items=[
            {"name": "frontend", "kind": "Service", "scope": "prod", "depends_on": ["api"]},
            {"name": "api", "kind": "Service", "scope": "prod", "depends_on": ["store"]},
            {
                "name": "store",
                "kind": "Service",
                "scope": "prod",
                "depends_on": ["frontend"],
                "health": "down",
            },
            {"name": "worker", "kind": "Service", "scope": "test", "depends_on": ["store"]},
            {"name": "store", "kind": "Service", "scope": "test", "health": "healthy"},
        ],
    )
    data, path = initialize(["mcp"], host_updates=[batch])
    analysis = data["analysis"]
    assert len(analysis["edges"]) == 4
    assert analysis["issues"][0]["affected"] == ["api", "frontend"]
    assert analysis["issues"][1]["title"] == "Circular dependency"
    assert "Circular dependency" in path.read_text()
    later = datetime.now(timezone.utc) + timedelta(minutes=16)
    stale = analyze(data["sources"], later)
    assert [r["title"] for r in stale["issues"]] == ["Observation overdue"]
    assert all(e["stale"] for e in stale["edges"])


def test_trace_edges_and_replica_shortfall_have_explicit_evidence():
    rows = list(
        records(
            {"edges": [{"caller": "frontend", "callee": "api", "namespace": "test"}]},
            "Service dependency",
        )
    )
    rows += list(records([{"name": "api", "namespace": "test", "health": "unhealthy"}], "Service"))
    rows += list(
        records(
            [
                {
                    "metadata": {"name": "consumer"},
                    "spec": {"replicas": 3},
                    "status": {"readyReplicas": 1},
                }
            ],
            "Deployment",
        )
    )
    result = analyze(
        [{"name": "catalog", "items": rows, "status": "Read"}], datetime.now(timezone.utc)
    )
    assert result["edges"][0]["unhealthy"]
    assert result["issues"][0]["affected"] == ["frontend"]
    assert "1/3 ready" in result["issues"][1]["evidence"]


def test_compose_declarations_and_missing_targets(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True)
    (tmp_path / "compose.yml").write_text("services:\n  web:\n    depends_on: [cache]\n")
    subprocess.run(["git", "add", "compose.yml"], check=True)
    monkeypatch.setenv("OPSPILOT_DB", str(tmp_path / "test.db"))
    data, _ = initialize(["git"])
    assert data["analysis"]["edges"][0]["dependency"] == "cache"
    assert data["analysis"]["issues"][0]["title"] == "Unverified dependency · cache"


def test_poller_detects_real_connection_loss_and_recovery(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    db = str(tmp_path / "monitor.db")
    monkeypatch.setattr(api.store, "database", db)
    monkeypatch.setattr(api.app.state, "monitor_interval", 60, raising=False)
    monkeypatch.setattr(api.app.state, "monitor_error", False, raising=False)
    client = TestClient(api.app)
    files = tmp_path / "workspace"
    files.mkdir()
    (files / "first.py").touch()
    mcp = FastMCP("files", stateless_http=True, json_response=True)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def list_projects() -> list[str]:
        return [p.name for p in files.iterdir()]

    with socket.socket() as sock, socket.socket() as closed:
        sock.bind(("127.0.0.1", 0))
        closed.bind(("127.0.0.1", 0))  # Reserved but not listening

        def configure(target):
            url = f"http://127.0.0.1:{target.getsockname()[1]}/mcp"
            (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"files": {"url": url}}}))

        configure(sock)
        server = uvicorn.Server(
            uvicorn.Config(mcp.streamable_http_app(), log_level="error", ws="none")
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()

        async def run():
            state = SimpleNamespace(state=SimpleNamespace())
            task = asyncio.create_task(watch(state, db, 0.12))

            async def wait_for(status):
                for _ in range(500):
                    await asyncio.sleep(0.04)
                    data = current(db, 60)
                    if data["sources"] and data["sources"][0]["status"] == status:
                        return data
                raise AssertionError("monitor never observed " + status)

            try:
                first = await wait_for("Read")
                assert first["sources"][0]["items"][0]["name"] == "first.py"
                configure(closed)
                failed = await wait_for("Failed")
                assert failed["analysis"]["issues"][0]["title"] == "Inventory read failed"
                (files / "next.py").touch()
                configure(sock)
                await wait_for("Read")
                saved = client.get("/environment").json()
                assert not saved["analysis"]["issues"]
                assert len(saved["sources"][0]["items"]) == 2
                assert any(h["failed"] for h in saved["monitor"]["history"])
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.01)
            assert server.started
            asyncio.run(run())
        finally:
            server.should_exit = True
            thread.join(timeout=5)
