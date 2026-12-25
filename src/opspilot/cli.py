import json
import os
from pathlib import Path

import httpx
import typer

app = typer.Typer(help="OpsPilot incident management CLI.")
BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")


def request(method: str, path: str, **kwargs):
    try:
        headers = dict(kwargs.pop("headers", {}) or {})
        api_key = os.getenv("OPSPILOT_API_KEY")
        if api_key:
            headers["X-API-Key"] = api_key
        timeout = kwargs.pop("timeout", 10)
        response = httpx.request(method, BASE_URL + path, timeout=timeout, headers=headers, **kwargs)
        response.raise_for_status()
        return response.json() if response.content else None
    except httpx.HTTPError as exc:
        typer.echo(f"API request failed: {exc}", err=True)
        raise typer.Exit(1) from exc


@app.command()
def create(title: str, severity: str = "medium", summary: str = ""):
    data = request(
        "POST", "/incidents", json={"title": title, "severity": severity, "summary": summary}
    )
    typer.echo(json.dumps(data, indent=2))


@app.command("follow-ups")
def follow_ups(
    owner: str = "",
    unassigned: bool = False,
    overdue: bool = False,
    limit: int = 100,
    offset: int = 0,
):
    """Show pending incident actions, earliest deadlines first."""
    params = dict(unassigned=unassigned, overdue=overdue, limit=limit, offset=offset)
    if owner:
        params["owner"] = owner
    typer.echo(json.dumps(request("GET", "/follow-ups", params=params), indent=2))


@app.command("list")
def list_incidents():
    typer.echo(json.dumps(request("GET", "/incidents"), indent=2))


@app.command()
def show(incident_id: str):
    typer.echo(json.dumps(request("GET", f"/incidents/{incident_id}"), indent=2))


@app.command()
def event(
    incident_id: str,
    service: str,
    message: str,
    source: str = "cli",
    severity: str = "info",
    kind: str = "note",
    deployment_id: str = "",
):
    payload = {
        "service": service,
        "message": message,
        "source": source,
        "severity": severity,
        "kind": kind,
        "deployment_id": deployment_id or None,
    }
    typer.echo(
        json.dumps(request("POST", f"/incidents/{incident_id}/events", json=payload), indent=2)
    )


@app.command()
def report(incident_id: str, output: Path = typer.Option(None, "--output", "-o")):
    headers = {}
    api_key = os.getenv("OPSPILOT_API_KEY")
    if api_key:
        headers["X-API-Key"] = api_key
    response = httpx.get(
        BASE_URL + f"/incidents/{incident_id}/report.md",
        timeout=10,
        headers=headers,
    )
    response.raise_for_status()
    if output:
        output.write_text(response.text, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    else:
        typer.echo(response.text)


@app.command("mcp")
def mcp_server():
    from .mcp_server import main

    main()


@app.command()
def serve(
    host: str = "127.0.0.1", port: int = 8000, discover_mcp: bool = True,
    monitor_seconds: int | None = typer.Option(None, envvar="OPSPILOT_MONITOR_SECONDS", min=0),
    monitor_stdio: list[str] = typer.Option(None, "--monitor-stdio", help="Repeatedly start this trusted user MCP command."),
):
    """Start the API. On first loopback launch, look for MCP inventory."""
    import uvicorn

    from .auth import auth_store
    from .db import is_postgres

    database = os.getenv("OPSPILOT_DB", "opspilot.db")
    if host not in {"127.0.0.1", "localhost", "::1"} and not auth_store(database).required():
        raise typer.BadParameter(
            "Set OPSPILOT_API_KEY, create a token or configure single sign-on "
            "before listening beyond this machine."
        )

    from .environment import initialize, snapshot

    if discover_mcp and host in {"127.0.0.1", "localhost", "::1"}:
        exists = is_postgres(database) or Path(database).exists()
        if not exists or not snapshot(database)["observed_at"]:
            data, path = initialize(["mcp"])
            typer.echo(f"MCP discovery checked {len(data['sources'])} sources. {path.as_uri()}")

    from .api import app as api

    if monitor_seconds is None:
        monitor_seconds = 60 if discover_mcp and host in {"127.0.0.1","localhost","::1"} else 0
    if 0 < monitor_seconds < 5:
        raise typer.BadParameter("Use 0 to disable monitoring or at least 5 seconds.")
    os.environ["OPSPILOT_MONITOR_SECONDS"] = str(monitor_seconds)
    api.state.monitor_stdio = monitor_stdio or ()
    uvicorn.run(api, host=host, port=port, reload=False)


@app.command("adapters")
def list_adapters():
    from .adapters import discover_adapters

    typer.echo(json.dumps(discover_adapters(), indent=2))


@app.command("query")
def query_adapter(name: str, query: str = "", params: str = "{}"):
    import json as json_module

    from .adapters import query_adapter as run_query

    result = run_query(name=name, query=query, params=json_module.loads(params))
    typer.echo(json.dumps(result, indent=2))


def approver_headers() -> dict[str, str]:
    """A token with the approver role is enough. Otherwise ask for the shared key."""
    if request("GET", "/auth/me").get("role") == "approver":
        return {}
    return {"X-Approver-Key": typer.prompt("Approver key", hide_input=True)}


@app.command()
def backup(output: Path):
    """Copy the SQLite database safely while the API runs. Keep the copy private."""
    import sqlite3
    from contextlib import closing

    from .db import is_postgres

    database = os.getenv("OPSPILOT_DB", "opspilot.db")
    if is_postgres(database):
        raise typer.BadParameter("Use pg_dump for PostgreSQL.")
    if not Path(database).is_file():
        raise typer.BadParameter(f"{database} does not exist.")
    try:
        os.close(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError as exc:
        raise typer.BadParameter(f"{output} already exists.") from exc
    with closing(sqlite3.connect(database)) as source, closing(sqlite3.connect(output)) as target:
        source.backup(target)
        result = target.execute("PRAGMA integrity_check").fetchone()[0]
    if result != "ok":
        typer.echo(f"Backup failed its integrity check: {result}", err=True)
        raise typer.Exit(1)
    typer.echo(f"Backup written to {output}")


tokens = typer.Typer(help="Manage named API tokens in the database set by OPSPILOT_DB.")
app.add_typer(tokens, name="token")


def token_store():
    from .auth import auth_store

    return auth_store(os.getenv("OPSPILOT_DB", "opspilot.db"))


@tokens.command("create")
def token_create(name: str, role: str = "responder", days: int = 90):
    """Create a token for one person or agent. Roles: viewer, responder, approver."""
    try:
        token = token_store().create_token(name, role, days)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo("Shown once. Use it as OPSPILOT_API_KEY or to sign in to the dashboard.", err=True)
    typer.echo(token)


@tokens.command("list")
def token_list():
    """List token names, roles and expiry. Token values are not stored."""
    typer.echo(json.dumps(token_store().list_tokens(), indent=2))


@tokens.command("revoke")
def token_revoke(name: str):
    """Revoke every token with this name. It takes effect on the next request."""
    typer.echo(f"Revoked {token_store().revoke(name)}")


@app.command("contain-approve")
def contain_approve(containment_id: str, approver: str = typer.Argument(""), live: bool = typer.Option(False, "--live")):
    """Human-approved Kubernetes containment execution."""
    record = request("GET", f"/containment/{containment_id}")
    mode = "LIVE" if live or not record["dry_run"] else "dry run"
    typer.echo(
        f"{mode}: {record['action_type']} on {record['target_identifier']}, "
        f"cluster {record['kube_context'] or 'default credentials'}, "
        f"rollback after {record['ttl_minutes']} minutes"
    )
    data = request(
        "POST",
        f"/containment/{containment_id}/approve",
        json={
            "approver": approver,
            "execute_immediately": True,
            "force_live": live,
        },
        headers=approver_headers(),
        timeout=240,
    )
    typer.echo(json.dumps(data, indent=2))


@app.command("contain-status")
def contain_status(containment_id: str):
    """Inspect a containment proposal."""
    typer.echo(json.dumps(request("GET", f"/containment/{containment_id}"), indent=2))


@app.command("contain-rollback")
def contain_rollback(containment_id: str, operator: str = typer.Argument("")):
    """Roll back executed Kubernetes containment."""
    data = request("POST", f"/containment/{containment_id}/rollback", params={"operator": operator}, headers=approver_headers(), timeout=240)
    typer.echo(json.dumps(data, indent=2))


@app.command("contain-reject")
def contain_reject(containment_id: str, operator: str = typer.Argument("")):
    """Reject a pending containment proposal."""
    data = request("POST", f"/containment/{containment_id}/reject", params={"operator": operator}, headers=approver_headers())
    typer.echo(json.dumps(data, indent=2))


@app.command()
def init(
    stdio: list[str] = typer.Option(None, "--stdio", help="Start a trusted user-configured MCP command by name."),
    only: list[str] = typer.Option(None, "--only", help="Use mcp for MCP only. Repeat to combine sources."),
    github_org: str | None = typer.Option(None, help="List repositories for this GitHub organization."),
):
    """Read MCP connections and CLI contexts and generate a local dashboard."""
    from .environment import initialize

    try:
        data, path = initialize(only, github_org, stdio=stdio or ())
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    for source in data["sources"]:
        typer.echo(f"{source['name']}  {source['status']}  {len(source['items'])}  {source['note']}")
    typer.echo(f"Dashboard: {path.as_uri()}")


@app.command("sync-mcp")
def sync_mcp():
    """Read a host inventory JSON array on stdin and generate the MCP dashboard."""
    import sys

    from pydantic import TypeAdapter, ValidationError

    from .environment import initialize
    from .mcp_inventory import HostInventory

    try:
        sources = TypeAdapter(list[HostInventory]).validate_json(sys.stdin.read())
        data, path = initialize(["mcp"], host_updates=sources)
    except (ValidationError, ValueError) as exc:
        raise typer.BadParameter("Expected a valid array of MCP inventory observations") from exc
    typer.echo(f"{len(data['sources'])} sources. Dashboard: {path.as_uri()}")
