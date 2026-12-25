import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from .adapters import KeyLookupError, discover_adapters, query_adapter
from .discovery import load_profile, merge_discovered_tools, save_profile
from .evidence import EvidenceStore
from .mcp_inventory import HostInventory

BASE_URL = os.getenv("OPSPILOT_URL", "http://127.0.0.1:8000").rstrip("/")
API_KEY = os.getenv("OPSPILOT_API_KEY")
mcp = FastMCP(
    "OpsPilot",
    instructions=(
        "For environment discovery, inventory visible infrastructure MCP tools in the host. "
        "Use authorized read-only list operations and send minimal labels in one "
        "sync_mcp_inventory batch. Use discover_environment with only=['mcp'] for direct refresh. "
        "Never include secrets or infer root cause from correlation."
    ),
)


def _headers():
    return {"X-API-Key": API_KEY} if API_KEY else {}


def _request(method: str, path: str, **kwargs):
    response = httpx.request(method, BASE_URL + path, headers=_headers(), timeout=10, **kwargs)
    response.raise_for_status()
    return response.json() if response.content else None


@mcp.tool()
def sync_mcp_inventory(sources: list[HostInventory]) -> dict[str, Any]:
    """Publish a complete batch from the host's visible MCP connections without vendor CLIs.

    For each authorized inventory read supply server, tool, and items with name, kind,
    optional scope, detail, health and depends_on (names in the same scope). Use
    Service dependency rows for observed caller-to-callee links. Do not guess links.
    Use partial=true for truncated reads, failed=true for
    errors, and server alone for listed-only tools. Never include credentials or raw responses.
    """
    from .environment import initialize

    data, path = initialize(["mcp"], host_updates=sources)
    return {"dashboard":path.as_uri(), **data}


@mcp.tool()
def discover_environment(only: list[str] | None = None, github_org: str | None = None) -> dict:
    """Read active CLI contexts and write a local SQLite snapshot and offline dashboard.
    Use only=["mcp"] to skip all vendor CLIs. Limit with mcp, git, docker, kubectl, gh, aws, az or gcloud. No infrastructure changes.
    """
    from .environment import initialize

    data, path = initialize(only, github_org)
    return {"dashboard": path.as_uri(), **data}


@mcp.tool()
def discover_evidence_sources() -> list[dict]:
    return discover_adapters()


@mcp.tool()
def query_evidence_source(name: str, query: str = "", params: dict | None = None) -> dict:
    try:
        return query_adapter(name=name, query=query, params=params)
    except KeyLookupError as exc:
        raise ValueError(
            f"Unknown adapter '{exc.args[0]}'. Use discover_evidence_sources first."
        ) from exc


@mcp.tool()
def scan_organization_tools(discovered_tools: list[dict], organization: str = "") -> dict:
    profile = merge_discovered_tools(discovered_tools)
    profile["organization"] = organization
    return save_profile(profile)


@mcp.resource("opspilot://organization/profile")
def organization_profile_resource() -> str:
    import json

    return json.dumps(load_profile(), indent=2)


@mcp.resource("opspilot://audit/{incident_id}")
def incident_audit_resource(incident_id: str) -> str:
    import json

    return json.dumps(_request("GET", f"/incidents/{incident_id}/audit"), indent=2)


@mcp.tool()
def get_organization_profile() -> dict:
    return load_profile()


@mcp.tool()
def bootstrap_incident_investigation(
    title: str, severity: str = "medium", summary: str = ""
) -> dict:
    incident = _request(
        "POST", "/incidents", json={"title": title, "severity": severity, "summary": summary}
    )
    profile = load_profile()
    sources = {
        category: [
            source["name"]
            for source in profile.get("sources", [])
            if category in source["categories"]
        ]
        for category in profile.get("categories", [])
    }
    return {"incident": incident, "profile": profile, "available_sources": sources}


@mcp.tool()
def add_sbom(
    asset_id: str,
    format: str = "cyclonedx",
    source: str = "sbom",
    external_ref: str | None = None,
    components: list[dict] | None = None,
) -> dict:
    payload = {
        "asset_id": asset_id,
        "format": format,
        "source": source,
        "external_ref": external_ref,
        "components": components or [],
    }
    return _request("POST", "/security/sbom", json=payload)


@mcp.tool()
def security_summary() -> dict:
    return _request("GET", "/security/summary")


@mcp.tool()
def add_security_asset(
    name: str,
    kind: str = "service",
    environment: str = "production",
    owner: str = "",
    repository: str | None = None,
    deployed_version: str | None = None,
    internet_facing: bool = False,
    external_ref: str | None = None,
) -> dict:
    payload = {
        "name": name,
        "kind": kind,
        "environment": environment,
        "owner": owner,
        "repository": repository,
        "deployed_version": deployed_version,
        "internet_facing": internet_facing,
        "external_ref": external_ref,
    }
    return _request("POST", "/security/assets", json=payload)


@mcp.tool()
def add_vulnerability(
    cve_id: str,
    title: str = "",
    severity: str = "unknown",
    cvss_score: float | None = None,
    package: str = "",
    installed_version: str = "",
    fixed_version: str | None = None,
    affected_assets: list[str] | None = None,
    known_exploited: bool = False,
    source: str = "scanner",
    external_ref: str | None = None,
) -> dict:
    payload = {
        "cve_id": cve_id,
        "title": title,
        "severity": severity,
        "cvss_score": cvss_score,
        "package": package,
        "installed_version": installed_version,
        "fixed_version": fixed_version,
        "affected_assets": affected_assets or [],
        "known_exploited": known_exploited,
        "source": source,
        "external_ref": external_ref,
    }
    return _request("POST", "/security/vulnerabilities", json=payload)


@mcp.tool()
def add_crypto_asset(
    name: str,
    kind: str = "certificate",
    algorithm: str = "",
    key_type: str = "",
    key_size: int | None = None,
    endpoint: str | None = None,
    pqc_status: str = "unknown",
    migration_owner: str = "",
    migration_target: str = "",
    data_retention_years: int | None = None,
    external_ref: str | None = None,
) -> dict:
    payload = {
        "name": name,
        "kind": kind,
        "algorithm": algorithm,
        "key_type": key_type,
        "key_size": key_size,
        "endpoint": endpoint,
        "pqc_status": pqc_status,
        "migration_owner": migration_owner,
        "migration_target": migration_target,
        "data_retention_years": data_retention_years,
        "external_ref": external_ref,
    }
    return _request("POST", "/security/cryptography", json=payload)


@mcp.tool()
def propose_containment_action(
    incident_id: str,
    asset_id: str,
    action_type: str,
    target_identifier: str,
    evidence_ids: list[str],
    justification: str,
    ttl_minutes: int = 15,
    replicas: int = 0,
    dry_run: bool = True,
) -> dict:
    """Prepare a typed reversible action; dry_run=False requests a real plan, not approval. Never approves or executes."""
    return _request(
        "POST",
        "/containment/propose",
        json={
            "incident_id": incident_id,
            "asset_id": asset_id,
            "action_type": action_type,
            "target_identifier": target_identifier,
            "evidence_ids": evidence_ids,
            "justification": justification,
            "ttl_minutes": ttl_minutes,
            "replicas": replicas,
            "dry_run": dry_run,
        },
    )


@mcp.tool()
def get_containment_action(containment_id: str) -> dict:
    """Read the immutable plan and current action state."""
    return _request("GET", f"/containment/{containment_id}")


@mcp.tool()
def list_containment_actions() -> list[dict]:
    return _request("GET", "/containment")


@mcp.tool()
def create_incident(title: str, severity: str = "medium", summary: str = "") -> dict:
    return _request(
        "POST", "/incidents", json={"title": title, "severity": severity, "summary": summary}
    )


@mcp.tool()
def list_incidents(
    status: str | None = None, severity: str | None = None, limit: int = 100, offset: int = 0
) -> list[dict]:
    params = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    if severity:
        params["severity"] = severity
    return _request("GET", "/incidents", params=params)


@mcp.tool()
def get_incident(incident_id: str) -> dict:
    return _request("GET", f"/incidents/{incident_id}")


@mcp.tool()
def add_event(
    incident_id: str,
    service: str,
    message: str,
    source: str = "ai-agent",
    severity: str = "info",
    kind: str = "note",
    deployment_id: str | None = None,
    external_ref: str | None = None,
    captured_by: str = "ai-agent",
) -> dict:
    return _request(
        "POST",
        f"/incidents/{incident_id}/events",
        json={
            "service": service,
            "message": message,
            "source": source,
            "severity": severity,
            "kind": kind,
            "deployment_id": deployment_id,
            "external_ref": external_ref,
            "captured_by": captured_by,
        },
    )


@mcp.tool()
def update_incident(
    incident_id: str,
    status: str | None = None,
    summary: str | None = None,
    owner: str | None = None,
    action_items: list[dict] | None = None,
) -> dict:
    payload = {
        key: value
        for key, value in {
            "status": status,
            "summary": summary,
            "owner": owner,
            "action_items": action_items,
        }.items()
        if value is not None
    }
    return _request("PATCH", f"/incidents/{incident_id}", json=payload)


@mcp.tool()
def generate_report(incident_id: str, format: str = "markdown") -> str | dict:
    if format == "json":
        return _request("GET", f"/incidents/{incident_id}/report")
    response = httpx.get(
        BASE_URL + f"/incidents/{incident_id}/report.md", headers=_headers(), timeout=10
    )
    response.raise_for_status()
    return response.text


@mcp.tool()
def get_audit_log(incident_id: str) -> list[dict]:
    return _request("GET", f"/incidents/{incident_id}/audit")


@mcp.tool()
def propose_mutation(action: str, payload: dict) -> dict:
    evidence_store = EvidenceStore(os.getenv("OPSPILOT_DB", "opspilot.db"))
    record = evidence_store.audit(
        None, "mutation.proposed", "agent", {"action": action, "payload": payload}
    )
    return {
        "approval_required": True,
        "approved": False,
        "preview": {"action": action, "payload": payload},
        "audit": record,
    }



def main():
    mcp.run(transport="stdio")


@mcp.tool()
def add_claim(
    incident_id: str,
    statement: str,
    evidence_ids: list[str] | None = None,
    owner: str = "",
    status: str = "proposed",
) -> dict:
    incident = _request("GET", f"/incidents/{incident_id}")
    claims = incident.get("claims", [])
    claims.append(
        {
            "statement": statement,
            "status": status,
            "evidence_ids": evidence_ids or [],
            "owner": owner,
        }
    )
    return _request("PATCH", f"/incidents/{incident_id}", json={"claims": claims})
