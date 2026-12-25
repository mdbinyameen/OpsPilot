"""Read-only inventory of the current workspace and selected CLI contexts."""

import json
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .adapters import discover_adapters
from .db import connect, is_postgres, prepare
from .discovery import load_profile
from .evidence import redact_text

LIMIT = 500


class Unavailable(Exception):
    pass


def run(*command: str) -> str:
    result = subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        env={
            **os.environ,
            "GH_PROMPT_DISABLED": "1",
            "AWS_PAGER": "",
            "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
        },
    )
    if result.returncode:
        error = result.stderr.lower()
        if any(x in error for x in ("forbidden", "accessdenied", "permission denied", "403")):
            raise Unavailable("Access denied. Check read permissions for the selected context.")
        if any(x in error for x in ("401", "unauthorized", "login", "credentials", "expired")):
            raise Unavailable("Authentication required. Check the active CLI session.")
        if "not a git repository" in error:
            raise Unavailable("Run from a Git checkout to include repository information.")
        if "current-context" in error:
            raise Unavailable("Select a Kubernetes context before discovery.")
        if "daemon" in error or "connection refused" in error:
            raise Unavailable("Service unreachable. Check the active context and service.")
        raise Unavailable("Read failed. Check the CLI connection, account and permissions.")
    return result.stdout.strip()


def clean(value):
    return redact_text(" ".join(str(value or "").split()))[:240]


def resource(name, kind, scope="", detail=""):
    if not name:
        raise ValueError("Missing resource name")
    return dict(name=clean(name), kind=clean(kind), scope=clean(scope), detail=clean(detail))


def workspace():
    root = Path(run("git", "rev-parse", "--show-toplevel"))
    yield resource(
        root.name,
        "Git repository",
        "Local checkout",
        run("git", "branch", "--show-current") or "Detached HEAD",
    )
    files = run("git", "-C", str(root), "ls-files", "-z").split("\0")
    manifests = {
        "pyproject.toml": "Python",
        "package.json": "Node.js",
        "go.mod": "Go",
        "Cargo.toml": "Rust",
        "pom.xml": "Java",
        "Dockerfile": "Container build",
    }
    for file in files:
        path = Path(file)
        if path.name in manifests:
            yield resource(file, "Manifest", root.name, manifests[path.name])
        elif file.startswith(".github/workflows/") and path.suffix in (".yaml", ".yml"):
            yield resource(file, "Workflow", root.name, "GitHub Actions")
        elif file in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
            target = root / file
            if target.is_symlink() or not target.is_file() or target.stat().st_size > 1024 * 1024:
                continue
            data = yaml.safe_load(target.read_text()) or {}
            from .mcp_inventory import dependencies

            for service, spec in data.get("services", {}).items():
                yield dict(resource(service,"Compose service",file,"Declared only"),
                           depends_on=dependencies((spec or {}).get("depends_on")),tool="Compose depends_on")


def docker():
    for line in run("docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}").splitlines():
        name, state = line.split("\t")
        yield resource(name, "Container", "Active Docker context", state)


def kubernetes():
    context = run("kubectl", "config", "current-context")
    if not context:
        raise Unavailable("Select a Kubernetes context before discovery.")
    yield resource(context, "Kubernetes context", "Local configuration", "Selected only")
    columns = "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,READY:.status.readyReplicas,DESIRED:.spec.replicas"
    output = run(
        "kubectl",
        "--context",
        context,
        "--request-timeout=10s",
        "get",
        "deployments",
        "-A",
        "--no-headers",
        "-o",
        columns,
    )
    for line in output.splitlines():
        ns, name, ready, desired = line.split()
        yield resource(name, "Deployment", ns, f"{ready}/{desired} ready")


def github(owner=None):
    rows = json.loads(
        run(
            "gh",
            "repo",
            "list",
            *([owner] if owner else []),
            "--limit",
            str(LIMIT + 1),
            "--json",
            "nameWithOwner,visibility,isArchived",
        )
    )
    for row in rows:
        yield resource(
            row["nameWithOwner"],
            "Repository",
            "GitHub",
            "Archived" if row["isArchived"] else row["visibility"],
        )


def aws():
    query = "Reservations[].Instances[].[InstanceId,Placement.AvailabilityZone,State.Name]"
    for name, zone, state in json.loads(
        run("aws", "ec2", "describe-instances", "--query", query, "--output", "json")
    ):
        yield resource(name, "EC2 instance", zone, state)


def azure():
    query = "[].{name:name,kind:type,group:resourceGroup,location:location}"
    for row in json.loads(run("az", "resource", "list", "--query", query, "--output", "json")):
        yield resource(row["name"], row["kind"], row["group"], row["location"])


def gcp():
    for row in json.loads(
        run("gcloud", "compute", "instances", "list", "--format=json(name,zone,status)")
    ):
        yield resource(row["name"], "Compute instance", row["zone"].split("/")[-1], row["status"])


# Only these fixed read operations may run. Never execute commands from adapter files.
SOURCES = {
    "git": ("Workspace", "Tracked files in this checkout", workspace),
    "docker": ("Docker", "Containers in the active context", docker),
    "kubectl": ("Kubernetes", "Deployments across the current context", kubernetes),
    "gh": ("GitHub", "Repositories owned by the signed-in account", github),
    "aws": ("AWS", "EC2 in the active account and region", aws),
    "az": ("Azure", "Resources in the active subscription", azure),
    "gcloud": ("Google Cloud", "Compute instances in the active project", gcp),
}


def collect(key, owner=None):
    title, scope, reader = SOURCES[key]
    if key == "gh" and owner:
        scope = f"Repositories owned by {owner}"
    items = []
    status, note = "Read", scope
    if not shutil.which(key):
        status, note = "Unavailable", f"{key} is not on PATH."
    else:
        try:
            for item in reader(owner) if key == "gh" else reader():
                if len(items) == LIMIT:
                    status, note = "Partial", f"Showing the first {LIMIT} records. {scope}."
                    break
                items.append(item)
        except (
            Unavailable,
            subprocess.TimeoutExpired,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            yaml.YAMLError,
        ) as exc:
            status = "Partial" if items else "Failed"
            note = (
                str(exc)
                if isinstance(exc, Unavailable)
                else (
                    "Timed out after 15 seconds."
                    if isinstance(exc, subprocess.TimeoutExpired)
                    else "Could not read the expected inventory format. Check the CLI and configuration."
                )
            )
    return dict(key=key, name=title, status=status, note=note, items=items)


def discover(only=None, github_org=None, host_updates=None, stdio=()):
    keys = list(dict.fromkeys(only or SOURCES))
    use_mcp = not only or "mcp" in keys
    if stdio and not use_mcp:
        raise ValueError("Include mcp when selecting a stdio server.")
    if "mcp" in keys:
        keys.remove("mcp")
    if not set(keys).issubset(SOURCES):
        raise ValueError("Choose sources from mcp, " + ", ".join(SOURCES))
    if github_org is not None and (
        "gh" not in keys or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}", github_org)
    ):
        raise ValueError("Use a GitHub organization name and include gh in your sources.")
    with ThreadPoolExecutor(max_workers=4) as pool:
        sources = list(pool.map(lambda key: collect(key, github_org), keys))
    if use_mcp:
        from .mcp_inventory import inventory

        database = os.getenv("OPSPILOT_DB", "opspilot.db")
        # FastMCP can invoke this synchronous entry point from an active event loop.
        with ThreadPoolExecutor(max_workers=1) as pool:
            sources = pool.submit(inventory, database, host_updates, stdio).result() + sources
    for label, load in (("MCP", lambda: load_profile()["sources"]), ("Adapter", discover_adapters)):
        try:
            for entry in load():
                name = clean(entry["name"])
                if label == "MCP":
                    if any(s["name"].casefold() == f"MCP · {name}".casefold() for s in sources):
                        continue
                sources.append(
                    dict(
                        key=f"{label}-{len(sources)}",
                        name=name,
                        status="Listed",
                        note=f"{label} inventory only. Access has not been checked.",
                        items=[],
                    )
                )
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            sources.append(
                dict(
                    key=label,
                    name=label,
                    status="Failed",
                    note="Check the inventory configuration file.",
                    items=[],
                )
            )
    return {"observed_at": datetime.now(timezone.utc).isoformat(), "sources": sources}


def snapshot(database, data=None):
    with connect(database) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS environment_snapshot (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)"
        )
        if data is not None:
            db.execute(
                "INSERT INTO environment_snapshot(id,payload) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                (json.dumps(data),),
            )
        row = db.execute("SELECT payload FROM environment_snapshot WHERE id=1").fetchone()
    return json.loads(row[0]) if row else {"observed_at": None, "sources": []}


def initialize(only=None, github_org=None, host_updates=None, stdio=()):
    database = os.getenv("OPSPILOT_DB", "opspilot.db")
    if is_postgres(database):
        target = Path("opspilot-environment.html").absolute()
    else:
        database = Path(database).absolute()
        target = database.with_name(database.stem + "-environment.html")
    prepare(database)
    data = discover(only, github_org, host_updates, stdio)
    from .monitor import analyze

    data["analysis"] = analyze(data["sources"], datetime.now(timezone.utc))
    snapshot(database, data)
    script = Path(__file__).with_name("environment.js").read_text(encoding="utf-8")
    payload = json.dumps(data).replace("<", "\\u003c")
    html = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpsPilot · Environment</title>
<body style="background:#f5f7fa;margin:0"><main style="max-width:1160px;margin:auto;padding:4%">
<opspilot-environment></opspilot-environment></main>
<script>{script}
document.querySelector("opspilot-environment").data={payload};
</script></body></html>"""
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, delete=False
    ) as file:
        file.write(html)
    os.replace(file.name, target)
    return data, target
