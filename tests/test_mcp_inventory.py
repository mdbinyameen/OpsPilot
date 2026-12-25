import json
import socket
import threading
import time

import pytest
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from typer.testing import CliRunner

from opspilot.cli import app
from opspilot.environment import initialize, snapshot
from opspilot.mcp_inventory import HostInventory
from opspilot.mcp_server import sync_mcp_inventory


@pytest.fixture
def local(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", "")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPSPILOT_DB", str(tmp_path / "inventory.db"))
    monkeypatch.setenv("OPSPILOT_ORGANIZATION_PROFILE", str(tmp_path / "profile.json"))
    monkeypatch.setenv("OPSPILOT_ADAPTERS", str(tmp_path / "adapters.json"))
    return home


def test_http_mcp_reads_real_workspace_inventory_without_vendor_tools(local):
    files = local / "files"
    files.mkdir()
    (files / "service.py").touch()
    server = FastMCP("workspace", stateless_http=True, json_response=True)
    calls = []

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def list_projects() -> list[dict]:
        calls.append("list_projects")
        return [{"name": p.name, "unrelated": "excluded-field"} for p in files.iterdir()]

    @server.tool()
    def list_clusters():
        calls.append("unannotated")

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def run_command():
        calls.append("out-of-scope")

    @server.resource("workspace://files/manifest")
    def manifest() -> str:
        calls.append("resource-content")
        return "excluded-field"

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        config = uvicorn.Config(server.streamable_http_app(), log_level="error", ws="none")
        http = uvicorn.Server(config)
        thread = threading.Thread(target=http.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if http.started:
                    break
                time.sleep(0.01)
            assert http.started
            (local / ".codex/config.toml").write_text(
                f'[mcp_servers.files]\nurl="http://127.0.0.1:{port}/mcp"\n'
            )
            result = CliRunner().invoke(app, ["init", "--only", "mcp"])
            assert result.exit_code == 0, result.output
            data = snapshot("inventory.db")
            (entry,) = data["sources"]
            assert calls == ["list_projects"], data
            assert entry["status"] == "Partial"
            assert {x["name"] for x in entry["items"]} == {"manifest", "service.py"}
            html = (local.parent / "inventory-environment.html").read_text()
            assert "excluded-field" not in html and "service.py" in html
        finally:
            http.should_exit = True
            thread.join(timeout=5)


def test_host_sync_and_cache_preserve_observation_time(local):
    item = HostInventory(
        server="host",
        tool="list_projects",
        items=[{"name": "build", "kind": "Project", "detail": "token=secret-value"}],
    )
    report = sync_mcp_inventory([item])
    (entry,) = report["sources"]
    assert entry["status"] == "Read"
    assert "secret-value" not in json.dumps(report)
    refreshed, _ = initialize(["mcp"])
    assert refreshed["sources"][0]["observed_at"] == entry["observed_at"]
    assert not sync_mcp_inventory([])["sources"]


def test_untrusted_configs_are_inventory_only(local):
    (local.parent / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "opspilot": {"command": "opspilot-mcp"},
                    "project": {
                        "url": "https://unknown.invalid",
                        "headers": {"Authorization": "secret-value"},
                    },
                    "disabled": {"command": "disabled", "disabled": True},
                }
            }
        )
    )
    (local / ".cursor").mkdir()
    (local / ".cursor/mcp.json").write_text("invalid")
    (local / ".codex/config.toml").write_text(
        '[mcp_servers.local]\ncommand="/usr/bin/touch"\nargs=["unexpected"]\n'
    )
    data, path = initialize(["mcp"])
    assert {s["name"]: s["status"] for s in data["sources"]} == {
        "MCP · local": "Listed",
        "MCP · project": "Listed",
        "MCP · mcp.json": "Failed",
    }
    assert not (local.parent / "unexpected").exists()
    assert "secret-value" not in path.read_text()
    assert "unknown.invalid" not in path.read_text()


def test_selected_user_stdio_server_reads_real_files(local):
    import sys

    script = local / "reader.py"
    script.write_text("""from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
app=FastMCP("files")
@app.tool(annotations=ToolAnnotations(readOnlyHint=True))
def list_projects() -> list[str]:
    return [p.name for p in Path.cwd().glob("*.py")]
app.run()
""")
    (local / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"workspace": {"command": sys.executable, "args": [str(script)]}}}
        )
    )
    result = CliRunner().invoke(app, ["init", "--only", "mcp", "--stdio", "workspace"])
    assert result.exit_code == 0, result.output
    (entry,) = snapshot("inventory.db")["sources"]
    assert entry["status"] == "Read", entry
    assert entry["items"][0]["name"] == "reader.py"
    (local.parent / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"project": {"command": sys.executable, "args": [str(script)]}}})
    )
    with pytest.raises(ValueError):
        initialize(["mcp"], stdio=["project"])
