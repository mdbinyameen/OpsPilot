"""MCP inventory. Host observations and direct server reads have distinct provenance."""

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import anyio
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from pydantic import BaseModel, Field

from .db import connect as open_database
from .evidence import redact_text

try:
    import tomllib
except ImportError:
    import tomli as tomllib

LIMIT = 500
# Never infer permission to run a tool from its description or a substring.
READERS = {
    "list_repositories": "Repository",
    "list_repos": "Repository",
    "list_projects": "Project",
    "list_clusters": "Cluster",
    "list_namespaces": "Namespace",
    "list_deployments": "Deployment",
    "list_services": "Service",
    "list_service_dependencies": "Service dependency",
    "list_service_edges": "Service dependency",
    "list_alerts": "Alert",
    "list_instances": "Instance",
    "list_dashboards": "Dashboard",
    "list_datasources": "Data source",
    "list_alert_rules": "Alert rule",
    "list_workflows": "Workflow",
    "list_stacks": "Stack",
}


class Observation(BaseModel):
    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(min_length=1, max_length=80)
    scope: str = Field(default="", max_length=240)
    detail: str = Field(default="", max_length=240)
    depends_on: list[str] = Field(default_factory=list, max_length=50)
    health: str = Field(default="", max_length=40)


class HostInventory(BaseModel):
    server: str = Field(min_length=1, max_length=120)
    tool: str = Field(default="", max_length=160)
    items: list[Observation] = Field(default_factory=list, max_length=LIMIT)
    partial: bool = False
    failed: bool = False


def label(value):
    if not isinstance(value, (str, int)):
        return ""
    text = " ".join(str(value).split())
    if "://" in text or "PRIVATE KEY" in text:
        return "[withheld]"
    return redact_text(text)[:240]


def dependencies(values):
    if isinstance(values, dict):
        values = list(values)
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return []
    names = [label(v.get("name") if isinstance(v, dict) else v) for v in values[:50]]
    return sorted({n for n in names if n and "[" not in n})


def project_observation(item):
    record = {k: label(v) for k, v in item.model_dump(exclude={"depends_on", "health"}).items()}
    if item.depends_on:
        record["depends_on"] = dependencies(item.depends_on)
    if item.health:
        record["health"] = label(item.health)
    return record


def source(name, status, note, items=None):
    return dict(
        name=label(name),
        status=status,
        note=note,
        items=items or [],
        observed_at=datetime.now(timezone.utc).isoformat(),
    )


def host_snapshot(database, updates=None):
    """A host sync replaces its previous batch, never mixing refresh timestamps."""
    with open_database(database) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS mcp_host (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)"
        )
        if updates is not None:
            entries = []
            for result in updates:
                tool = label(result.tool)
                items = [project_observation(item) for item in result.items]
                if result.failed:
                    status, note, items = (
                        "Failed",
                        "Host read failed. Check access in the host.",
                        [],
                    )
                elif not tool:
                    if items:
                        raise ValueError("Host records require a source tool")
                    status, note = "Listed", "Visible to the host. No inventory read."
                else:
                    status = "Partial" if result.partial else "Read"
                    note = f"Host report · {tool}" + (
                        " · limited results" if result.partial else ""
                    )
                entries.append(
                    dict(source(result.server, status, note, items), origin="host", tool=tool)
                )
            db.execute(
                "INSERT INTO mcp_host(id,payload) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                (json.dumps(entries),),
            )
        row = db.execute("SELECT payload FROM mcp_host WHERE id=1").fetchone()
    return json.loads(row[0]) if row else []


def configurations():
    home = Path.home()
    paths = [
        (home / ".codex/config.toml", True),
        (home / ".cursor/mcp.json", True),
        (home / ".claude.json", True),
        (home / ".claude/claude_desktop_config.json", True),
        (home / "Library/Application Support/Claude/claude_desktop_config.json", True),
        (home / "Library/Application Support/Code/User/mcp.json", True),
        (home / ".config/Code/User/mcp.json", True),
        (home / ".mcp.json", True),
        (Path(".mcp.json"), False),
        (Path(".vscode/mcp.json"), False),
        (Path(".cursor/mcp.json"), False),
        (Path(".codex/config.toml"), False),
    ]
    seen = set()
    for path, trusted in paths:
        try:
            if not path.is_file() or path.is_symlink():
                continue
            parse = tomllib.loads if path.suffix == ".toml" else json.loads
            config = parse(path.read_text(encoding="utf-8"))
            servers = config.get("mcp_servers", config.get("mcpServers", config.get("servers", {})))
            for name, spec in servers.items():
                if (
                    not isinstance(spec, dict)
                    or spec.get("disabled")
                    or spec.get("enabled") is False
                ):
                    continue
                if (
                    name.lower() == "opspilot"
                    or Path(str(spec.get("command", ""))).name == "opspilot-mcp"
                ):
                    continue
                if name.casefold() in seen:
                    continue
                seen.add(name.casefold())
                yield name, spec, trusted
        except (ValueError, OSError, AttributeError, TypeError):
            yield path.name, None, False


def records(payload, kind):
    """Only project labels from known collection shapes. Never store raw responses."""
    if isinstance(payload, dict):
        keys = (
            "items",
            "results",
            "result",
            "repositories",
            "repos",
            "projects",
            "clusters",
            "namespaces",
            "deployments",
            "services",
            "edges",
            "dependencies",
            "alerts",
            "instances",
            "dashboards",
            "datasources",
            "workflows",
            "stacks",
            "rules",
        )
        payload = next((payload[k] for k in keys if isinstance(payload.get(k), list)), None)
    if not isinstance(payload, list):
        raise ValueError("Unsupported inventory")
    for obj in payload:
        if isinstance(obj, str):
            obj = {"name": obj}
        if not isinstance(obj, dict):
            raise ValueError("Invalid item")
        metadata = obj.get("metadata") or {}
        name = label(
            obj.get("full_name")
            or obj.get("nameWithOwner")
            or obj.get("name")
            or obj.get("title")
            or metadata.get("name")
            or (obj.get("labels") or {}).get("alertname")
        )
        if kind == "Service dependency":
            name = label(obj.get("caller") or obj.get("source") or obj.get("parent"))
        if not name:
            raise ValueError("Unnamed inventory")
        record = dict(
            name=name,
            kind=kind,
            scope=label(metadata.get("namespace") or obj.get("region") or obj.get("namespace")),
            detail=label(obj.get("visibility") or obj.get("state") or obj.get("status")),
        )

        if kind == "Service dependency":
            record["depends_on"] = dependencies(
                obj.get("callee") or obj.get("target") or obj.get("child")
            )
            if not record["depends_on"]:
                raise ValueError("Missing target")
        elif kind == "Service":
            record["depends_on"] = dependencies(
                obj.get("depends_on") or obj.get("dependencies") or obj.get("dependsOn")
            )
        status = obj.get("status")
        if isinstance(status, dict) and kind == "Deployment":
            desired = (obj.get("spec") or {}).get("replicas", status.get("replicas"))
            ready = status.get("readyReplicas", 0)
            if isinstance(desired, int) and isinstance(ready, int):
                record["detail"] = f"{ready}/{desired} ready"
                if ready < desired:
                    record["health"] = "down" if ready == 0 else "degraded"
        if isinstance(status, dict):
            status = status.get("state") or status.get("health")
        if health := label(obj.get("health") or obj.get("state") or status):
            record["health"] = health
        yield record


async def read_session(session, name):
    caps = (await session.initialize()).capabilities
    items, reads, gaps = [], [], []
    if caps.resources:
        page = await session.list_resources()
        for entry in page.resources[:LIMIT]:
            items.append(
                dict(name=label(entry.name), kind="MCP resource", scope="", detail="Metadata only")
            )
        reads.append("resources/list")
        if page.nextCursor or len(page.resources) > LIMIT:
            gaps.append("resource limit")
    if caps.tools:
        page = await session.list_tools()
        if page.nextCursor:
            gaps.append("additional tools")
        for tool in page.tools:
            if tool.name not in READERS:
                continue
            if (
                not tool.annotations
                or tool.annotations.readOnlyHint is not True
                or tool.annotations.destructiveHint is True
                or tool.inputSchema.get("required")
            ):
                gaps.append("host authorization or arguments needed")
                continue
            if len(items) >= LIMIT:
                gaps.append("record limit")
                break
            try:
                result = await session.call_tool(tool.name, {})
                if result.isError:
                    raise ValueError("Tool error")
                data = result.structuredContent
                if data is None:
                    data = json.loads(result.content[0].text)
                for item in records(data, READERS[tool.name]):
                    if len(items) >= LIMIT:
                        gaps.append("record limit")
                        break
                    items.append(dict(item, tool=tool.name))
                if isinstance(data, dict) and any(
                    data.get(k) for k in ("nextCursor", "next_cursor", "has_more", "next")
                ):
                    gaps.append("additional results")
                reads.append(tool.name)
            except (ValueError, AttributeError, IndexError, TypeError):
                gaps.append(tool.name + " incomplete")
    if not reads and not gaps:
        return dict(source(name, "Listed", "Connected. No supported read-only inventory tools."),origin="direct")
    status = "Read" if not gaps else "Partial" if reads or items else "Failed"
    return source(name, status, "Direct MCP · " + ", ".join(dict.fromkeys(reads + gaps)), items)


async def read_stdio(name, spec):
    # The operator explicitly named this user-level server on this CLI invocation.
    env = {key: os.environ[key] for key in spec.get("env_vars", []) if key in os.environ}
    env.update(spec.get("env", {}))
    params = StdioServerParameters(
        command=spec["command"],
        args=spec.get("args", []),
        env=env,
        cwd=spec.get("cwd") or str(Path.home()),
    )
    with open(os.devnull, "w") as log:
        async with stdio_client(params, errlog=log) as streams:
            async with ClientSession(*streams) as session:
                return await read_session(session, name)


async def connect(name, spec, trusted, stdio):
    if spec is None:
        return source(name, "Failed", "Could not parse MCP configuration.")
    if trusted and spec.get("command") and name in stdio:
        try:
            with anyio.fail_after(20):
                return await read_stdio(name, spec)
        except Exception:
            return source(name, "Failed", "Check the selected stdio command and authentication.")
    if not trusted or spec.get("command") or not spec.get("url") or spec.get("type") == "sse":
        return source(name, "Listed", "Use the connected host for project, stdio or SSE inventory.")
    try:
        url = spec["url"]
        parts = urlsplit(url)
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        if (
            not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or (parts.scheme != "https" and not (local and parts.scheme == "http"))
        ):
            return source(name, "Listed", "Endpoint requires the connected host.")
        headers = dict(spec.get("http_headers") or spec.get("headers") or {})
        for key, env in spec.get("env_http_headers", {}).items():
            headers[key] = os.environ[env]
        if spec.get("bearer_token_env_var"):
            headers["Authorization"] = "Bearer " + os.environ[spec["bearer_token_env_var"]]
        if any("${" in value for value in headers.values()):
            return source(name, "Listed", "Resolve authentication through the connected host.")
        with anyio.fail_after(15):
            async with httpx.AsyncClient(
                headers=headers, timeout=10, follow_redirects=False, trust_env=False
            ) as http:
                async with streamable_http_client(url, http_client=http) as (reader, writer, _):
                    async with ClientSession(reader, writer) as session:
                        return await read_session(session, name)
    except TimeoutError:
        return source(name, "Failed", "MCP connection timed out.")
    except Exception:
        # SDK errors can contain endpoint URLs, request details or server-provided text.
        return source(name, "Failed", "Check MCP availability and authentication in the host.")


async def read_all(configs, stdio):
    limit = asyncio.Semaphore(4)

    async def bounded(config):
        async with limit:
            return await connect(*config, stdio)

    return await asyncio.gather(*(bounded(c) for c in configs))


def inventory(database, updates=None, stdio=()):
    entries = host_snapshot(database, updates)
    for entry in entries:
        entry["origin"] = "host"
        if updates is None:
            entry["note"] = "Saved host result · " + entry["note"]
    known = {s["name"].casefold() for s in entries}
    configs = [
        c
        for c in configurations()
        if c[0].casefold() not in known or c[0] in stdio or (c[2] and c[1] and c[1].get("url"))
    ]
    permitted = {
        name for name, spec, trusted in configs if trusted and spec and spec.get("command")
    }
    if set(stdio) - permitted:
        raise ValueError("Choose an existing enabled user-level stdio server by exact name.")
    entries = [s for s in entries if s["name"] not in stdio]
    if configs:
        entries.extend(asyncio.run(read_all(configs, stdio)))
    for i, entry in enumerate(entries):
        entry.setdefault("origin", "direct" if entry["status"] != "Listed" else "listed")
        entry["key"] = f"mcp-{i}"
        entry["name"] = "MCP · " + entry["name"]
    return entries
