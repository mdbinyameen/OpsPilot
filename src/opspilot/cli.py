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
        response = httpx.request(method, BASE_URL + path, timeout=10, headers=headers, **kwargs)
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
def serve(host: str = "127.0.0.1", port: int = 8000):
    import uvicorn

    uvicorn.run("opspilot.api:app", host=host, port=port, reload=False)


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


@app.command("contain-approve")
def contain_approve(containment_id: str, approver: str, live: bool = typer.Option(False, "--live")):
    """Human-approved Kubernetes containment execution."""
    approver_key = typer.prompt("Approver key", hide_input=True)
    data = request(
        "POST",
        f"/containment/{containment_id}/approve",
        json={
            "approver": approver,
            "execute_immediately": True,
            "force_live": live,
        },
        headers={"X-Approver-Key": approver_key},
    )
    typer.echo(json.dumps(data, indent=2))


@app.command("contain-status")
def contain_status(containment_id: str):
    """Inspect a containment proposal."""
    typer.echo(json.dumps(request("GET", f"/containment/{containment_id}"), indent=2))


@app.command("contain-keep")
def contain_keep(containment_id: str, approver: str):
    """Human-approved keep that removes the automatic rollback deadline."""
    approver_key = typer.prompt("Approver key", hide_input=True)
    data = request("POST", f"/containment/{containment_id}/keep", params={"approver": approver}, headers={"X-Approver-Key": approver_key})
    typer.echo(json.dumps(data, indent=2))


@app.command("contain-rollback")
def contain_rollback(containment_id: str, operator: str):
    """Roll back executed Kubernetes containment."""
    approver_key = typer.prompt("Approver key", hide_input=True)
    data = request("POST", f"/containment/{containment_id}/rollback", params={"operator": operator}, headers={"X-Approver-Key": approver_key})
    typer.echo(json.dumps(data, indent=2))
