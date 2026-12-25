"""Periodic read-only MCP checks and deterministic, scoped dependency analysis."""

import asyncio
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from graphlib import CycleError, TopologicalSorter

from .db import connect
from .environment import snapshot
from .mcp_inventory import inventory

HOST_MAX_AGE = 900
HISTORY_LIMIT = 120
logger = logging.getLogger(__name__)


def age(now, stamp):
    return (now - datetime.fromisoformat(stamp)).total_seconds()


def analyze(sources, now, interval=60):
    """Treat a service as local to its MCP server and scope. Never join on name alone."""
    edges, risks = {}, []
    reverse = defaultdict(set)
    known, unhealthy = set(), {}
    scopes = defaultdict(dict)
    monitored = 0

    def risk(level, title, evidence, src, **extra):
        risks.append(
            dict(
                level=level,
                title=title,
                evidence=evidence,
                source=src["name"],
                observed_at=src.get("observed_at"),
                **extra,
            )
        )

    for src in sources:
        status = src["status"]
        stamp = src.get("observed_at")
        origin = src.get("origin")
        if origin == "direct":
            monitored += 1
        stale = bool(
            stamp
            and age(now, stamp) > (max(interval * 3, 90) if origin == "direct" else HOST_MAX_AGE)
        )
        if status == "Failed":
            risk("High", "Inventory read failed", src["note"], src)
            continue
        if status == "Listed":
            continue
        if status == "Partial":
            risk("Warning", "Incomplete coverage", src["note"], src)
        if stale:
            risk(
                "Warning",
                "Observation overdue",
                "Refresh this source through the signed-in host."
                if origin == "host"
                else "Check the collector and refresh this inventory.",
                src,
            )
        for row in src["items"]:
            name = row["name"]
            kind = row["kind"].casefold()
            scope = row.get("scope", "")
            key = (src["name"], scope, name)
            tool = row.get("tool") or src.get("tool") or src["name"]
            if kind in {"service", "compose service", "service dependency"}:
                if kind != "service dependency":
                    known.add(key)
                for dep in row.get("depends_on", []):
                    target = (*key[:2], dep)
                    if not stale:
                        reverse[target].add(key)
                        scopes[key[:2]].setdefault(name, set()).add(dep)
                    edges[key, target] = dict(
                        caller=name,
                        dependency=dep,
                        source=src["name"],
                        scope=scope,
                        evidence=tool,
                        observed_at=stamp,
                        stale=stale,
                    )
            state = (row.get("health") or row.get("detail", "")).strip().casefold()
            if stale or kind not in {
                "service",
                "deployment",
                "instance",
                "alert",
                "alert rule",
                "cluster",
            }:
                continue
            if (kind == "alert" and state == "active") or state in {
                "down",
                "failed",
                "unhealthy",
                "unavailable",
                "critical",
                "firing",
                "degraded",
                "warning",
                "crashloopbackoff",
            }:
                unhealthy[(key, kind)] = (state, src, tool, row.get("detail", ""))
    for (key, kind), (state, src, tool, detail) in unhealthy.items():
        affected = set()
        if kind == "service":
            pending = [key]
            while pending:
                current = pending.pop()
                for caller in reverse[current]:
                    if caller != key and caller not in affected:
                        affected.add(caller)
                        pending.append(caller)
        risk(
            "Warning" if state in {"warning", "degraded"} else "High",
            f"{key[2]} reported {state}",
            " · ".join(filter(None, [tool, key[1], detail if detail != state else ""])),
            src,
            affected=sorted(k[2] for k in affected),
        )

    for (caller, target), edge in edges.items():
        edge["resolved"] = target in known
        edge["unhealthy"] = (target, "service") in unhealthy
        if not edge["resolved"] and not edge["stale"] and caller in known:
            risk(
                "Warning",
                f"Unverified dependency · {target[2]}",
                f"{caller[2]} references an unlisted service. Check inventory coverage in {edge['scope'] or 'this scope'}.",
                {"name": edge["source"], "observed_at": edge["observed_at"]},
            )
    for (server, scope), graph in scopes.items():
        try:
            TopologicalSorter(graph).prepare()
        except CycleError as exc:
            # graphlib reports predecessor to successor. Display caller to dependency.
            cycle = list(reversed(exc.args[1]))
            edge = edges[(server, scope, cycle[0]), (server, scope, cycle[1])]
            risk(
                "Warning",
                "Circular dependency",
                " → ".join(cycle) + f" · {scope or server}",
                {"name": server, "observed_at": edge["observed_at"]},
            )
    risks.sort(key=lambda r: r["level"] != "High")
    return dict(issues=risks, edges=list(edges.values()), services=len(known), direct=monitored)


CHECKS_TABLE = (
    "CREATE TABLE IF NOT EXISTS mcp_checks "
    "(id INTEGER PRIMARY KEY, summary TEXT, current_sources TEXT)"
)


def check(database, interval, stdio=()):
    # The poller owns only this table. A host sync or CLI snapshot can arrive mid-read.
    started = datetime.now(timezone.utc).isoformat()
    entries = inventory(database, stdio=stdio)
    now = datetime.now(timezone.utc)
    data = analyze(entries, now, interval)
    result = dict(
        started_at=started,
        checked_at=now.isoformat(),
        direct=data["direct"],
        issues=len(data["issues"]),
        failed=sum(s["status"] == "Failed" for s in entries),
    )
    with connect(database) as db:
        db.execute(CHECKS_TABLE)
        db.execute("UPDATE mcp_checks SET current_sources=NULL WHERE current_sources IS NOT NULL")
        db.execute(
            "INSERT INTO mcp_checks(summary,current_sources) VALUES(?,?)",
            (json.dumps(result), json.dumps(entries)),
        )
        db.execute(
            "DELETE FROM mcp_checks WHERE id <= (SELECT MAX(id) FROM mcp_checks) - ?",
            (HISTORY_LIMIT,),
        )
    return result


def current(database, interval, error=False):
    base = snapshot(database)
    with connect(database) as db:
        db.execute(CHECKS_TABLE)
        rows = db.execute(
            "SELECT summary,current_sources FROM mcp_checks ORDER BY id DESC LIMIT 24"
        ).fetchall()
    if not rows:
        return base
    history = [json.loads(row[0]) for row in rows]
    checked = history[0]["checked_at"]
    entries = json.loads(rows[0][1])
    # Prefer a newer manual snapshot until the next check; retain all non-MCP observations.
    if (base["observed_at"] or "") <= history[0].get("started_at", checked):
        retained = [s for s in base["sources"] if not s["key"].startswith("mcp-")]
        base["sources"] = entries + retained
        base["observed_at"] = checked
    now = datetime.now(timezone.utc)
    analysis = analyze(base["sources"], now, interval)
    overdue = age(now, checked) > max(interval * 3, 90)
    base["monitor"] = dict(
        interval=interval,
        checked_at=checked,
        history=history,
        state="Error" if error else "Delayed" if overdue else "Running",
    )
    base["analysis"] = analysis
    return base


async def watch(app, database, interval, stdio=()):
    while True:
        try:
            await asyncio.to_thread(check, database, interval, stdio)
            app.state.monitor_error = False
        except Exception:
            # Exceptions from third-party clients may contain authentication material.
            logger.warning("MCP check failed. Retaining the last snapshot until the next check.")
            app.state.monitor_error = True
        await asyncio.sleep(interval)
