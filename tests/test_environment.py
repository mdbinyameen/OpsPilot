import json
import subprocess

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from opspilot import api
from opspilot.cli import app
from opspilot.environment import discover, initialize, snapshot
from opspilot.mcp_server import discover_environment


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db = tmp_path / "inventory.db"
    monkeypatch.setenv("OPSPILOT_DB", str(db))
    monkeypatch.setenv("OPSPILOT_ADAPTERS", str(tmp_path / "adapters.json"))
    monkeypatch.setenv("OPSPILOT_ORGANIZATION_PROFILE", str(tmp_path / "profile.json"))
    subprocess.run(["git", "init", "-q"], check=True)
    (tmp_path / "compose.yaml").write_text(
        "services:\n  orders:\n    environment:\n      TOKEN: never-publish\n"
    )
    (tmp_path / "pyproject.toml").touch()
    subprocess.run(["git", "add", "compose.yaml", "pyproject.toml"], check=True)
    return db


def test_init_reads_git_and_publishes_only_inventory(workspace, monkeypatch):
    result = CliRunner().invoke(app, ["init", "--only", "git"])
    assert result.exit_code == 0, result.output
    html = (workspace.parent / "inventory-environment.html").read_text()
    assert "orders" in html and "never-publish" not in html
    saved = snapshot(workspace)
    (source,) = saved["sources"]
    assert source["status"] == "Read"
    assert {item["kind"] for item in source["items"]} == {
        "Git repository",
        "Manifest",
        "Compose service",
    }
    monkeypatch.setattr(api.store, "database", str(workspace))
    monkeypatch.setenv("OPSPILOT_API_KEY", "test")
    client = TestClient(api.app)
    assert client.get("/environment").status_code == 401
    client.headers["X-API-Key"] = "test"
    assert client.get("/environment").json() == saved
    assert (
        client.get("/environment", headers={"Origin": "https://example.invalid"}).status_code == 403
    )


def test_mcp_snapshot_handles_missing_tools_and_untrusted_metadata(workspace, monkeypatch):
    path = workspace.parent
    (path / "profile.json").write_text(
        json.dumps({"sources": [{"name": "</script><script>unsafe()"}]})
    )
    (path / "adapters.json").write_text(
        json.dumps({"adapters": {"custom": {"command": ["touch", "executed"]}}})
    )
    monkeypatch.setenv("PATH", "")
    report = discover_environment(["docker"])
    assert [s["status"] for s in report["sources"]] == ["Unavailable", "Listed", "Listed"]
    assert not (path / "executed").exists()
    assert "</script><script>unsafe()" not in (path / "inventory-environment.html").read_text()
    assert snapshot(workspace)["sources"] == report["sources"]


def test_refresh_replaces_previous_snapshot_and_preserves_partial_results(workspace):
    initialize(["git"])
    (workspace.parent / "compose.yaml").write_text("services: [")
    data, _ = initialize(["git"])
    assert data["sources"][0]["status"] == "Partial"
    assert data["sources"][0]["items"][0]["kind"] == "Git repository"
    assert "orders" not in json.dumps(snapshot(workspace))
    with pytest.raises(ValueError):
        discover(["not-a-reader"])
    with pytest.raises(ValueError):
        discover(["gh"], "--help")
