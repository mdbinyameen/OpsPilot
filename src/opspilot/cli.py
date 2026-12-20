import json
import os
from pathlib import Path

import httpx
import typer

app = typer.Typer(help="OpsPilot reversible infrastructure actions and incident evidence.")
BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000").rstrip("/")


def request(method: str, path: str, **kwargs):
    try:
        headers = dict(kwargs.pop("headers", {}) or {})
        api_key = os.getenv("OPSPILOT_API_KEY")
        if api_key:
            headers["X-API-Key"] = api_key
        response = httpx.request(method, BASE_URL + path, timeout=60, headers=headers, **kwargs)
        response.raise_for_status()
        return response.json() if response.content else None
    except httpx.HTTPError as exc:
        typer.echo(f"API request failed: {exc}", err=True)
        if isinstance(exc, httpx.HTTPStatusError):
            typer.echo(exc.response.text, err=True)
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


def print_json(data):
    typer.echo(json.dumps(data, indent=2))


def operator_headers():
    return {"X-Approver-Key": typer.prompt("Approver key", hide_input=True)}


@app.command("contain-propose")
def contain_propose(incident_id: str, asset_id: str, target: str, evidence_id: str,
                    justification: str, replicas: int = 0, ttl_minutes: int = 15,
                    action_type: str = "demo_scale", execute: bool = typer.Option(False, "--execute")):
    """Prepare a plan. --execute requests a mutable plan, NOT approval."""
    print_json(request("POST", "/containment/propose", json={
        "incident_id": incident_id, "asset_id": asset_id, "target_identifier": target,
        "evidence_ids": [evidence_id], "justification": justification,
        "replicas": replicas, "ttl_minutes": ttl_minutes, "action_type": action_type,
        "dry_run": not execute,
    }))


@app.command("contain-list")
def contain_list():
    print_json(request("GET", "/containment"))


@app.command("contain-approve")
def contain_approve(containment_id: str, approver: str):
    """Review this exact plan and approve it using a separate human credential."""
    record = request("GET", f"/containment/{containment_id}")
    print_json(record)
    if not record.get("plan_digest"):
        raise typer.BadParameter("Legacy action must be re-proposed")
    typer.confirm("Approve precisely this plan?", abort=True)
    print_json(request("POST", f"/containment/{containment_id}/approve", json={
        "approver": approver, "plan_digest": record["plan_digest"],
    }, headers=operator_headers()))


@app.command("contain-status")
def contain_status(containment_id: str):
    print_json(request("GET", f"/containment/{containment_id}"))


@app.command("contain-audit")
def contain_audit(containment_id: str):
    print_json(request("GET", f"/containment/{containment_id}/audit"))


@app.command("contain-rollback")
def contain_rollback(containment_id: str, operator: str):
    typer.confirm("Request rollback?", abort=True)
    print_json(request("POST", f"/containment/{containment_id}/rollback",
                       params={"operator": operator}, headers=operator_headers()))


@app.command("contain-keep")
def contain_keep(containment_id: str, operator: str):
    typer.confirm("Keep this change and cancel automatic rollback?", abort=True)
    print_json(request("POST", f"/containment/{containment_id}/keep",
                       json={"operator": operator}, headers=operator_headers()))


@app.command("contain-extend")
def contain_extend(containment_id: str, operator: str, minutes: int):
    print_json(request("POST", f"/containment/{containment_id}/extend",
                       json={"operator": operator, "minutes": minutes}, headers=operator_headers()))


@app.command("contain-reject")
def contain_reject(containment_id: str, operator: str):
    print_json(request("POST", f"/containment/{containment_id}/reject",
                       json={"operator": operator}, headers=operator_headers()))


@app.command("demo")
def demo():
    """Offline, isolated demonstration of the reversible-action state machine."""
    from tempfile import TemporaryDirectory

    from .containment import (
        ContainmentActionType,
        ContainmentRecord,
        ContainmentStore,
        DemoScaleProvider,
        ReversibleActions,
    )

    with TemporaryDirectory() as directory:
        service = ReversibleActions(ContainmentStore(str(Path(directory) / "demo.db")))
        provider = DemoScaleProvider(service.store)
        record = service.prepare(ContainmentRecord(
            id="demo-action", incident_id="demo-incident", asset_id="demo-web",
            target_identifier="demo/web", action_type=ContainmentActionType.DEMO_SCALE,
            evidence_ids=["fictional-demo-evidence"], justification="Demonstrate temporary scale-down",
            replicas=0, ttl_minutes=1, dry_run=False,
        ))
        typer.echo("SIMULATION ONLY: no Kubernetes, network, credentials or existing database used.")
        print_json(record.rollback_payload)
        typer.confirm("Approve the simulated change?", abort=True)
        active = service.approve(record.id, "demo-human", record.plan_digest)
        typer.echo(f"Applied: {provider.read('demo/web')['replicas']} desired replicas")
        typer.echo("Advancing the demo clock to expiry...")
        service.sweep(active.rollback_due_at)
        restored = service.get(record.id)
        typer.echo(f"{restored.status.value}: {provider.read('demo/web')['replicas']} desired replicas")
        print_json(service.store.audit(record.id))
