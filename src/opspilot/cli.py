import json
import os
from pathlib import Path
import httpx
import typer

app = typer.Typer(help="OpsPilot incident management CLI.")
BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000")


def request(method: str, path: str, **kwargs):
    try:
        response = httpx.request(method, BASE_URL + path, timeout=10, **kwargs)
        response.raise_for_status()
        return response.json() if response.content else None
    except httpx.HTTPError as exc:
        typer.echo(f"API request failed: {exc}", err=True)
        raise typer.Exit(1) from exc


@app.command()
def create(title: str, severity: str = "medium", summary: str = ""):
    """Create an incident."""
    data = request("POST", "/incidents", json={
        "title": title, "severity": severity, "summary": summary
    })
    typer.echo(json.dumps(data, indent=2))


@app.command("list")
def list_incidents():
    """List incidents."""
    typer.echo(json.dumps(request("GET", "/incidents"), indent=2))


@app.command()
def show(incident_id: str):
    """Show one incident."""
    typer.echo(json.dumps(request("GET", f"/incidents/{incident_id}"), indent=2))


@app.command()
def event(incident_id: str, service: str, message: str,
          source: str = "cli", severity: str = "info", kind: str = "note",
          deployment_id: str = ""):
    """Attach an event to an incident."""
    payload = {"service": service, "message": message, "source": source,
               "severity": severity, "kind": kind,
               "deployment_id": deployment_id or None}
    typer.echo(json.dumps(request("POST", f"/incidents/{incident_id}/events",
                                  json=payload), indent=2))


@app.command()
def report(incident_id: str, output: Path = typer.Option(None, "--output", "-o")):
    """Generate a Markdown incident report."""
    response = httpx.get(BASE_URL + f"/incidents/{incident_id}/report.md", timeout=10)
    response.raise_for_status()
    if output:
        output.write_text(response.text, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    else:
        typer.echo(response.text)


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000):
    """Run the local API server."""
    import uvicorn
    uvicorn.run("opspilot.api:app", host=host, port=port, reload=False)
