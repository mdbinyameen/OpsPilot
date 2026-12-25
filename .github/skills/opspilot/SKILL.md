---
name: opspilot
description: Discover organization tools and run vendor-neutral, evidence-first incident investigations.
---

# OpsPilot incident workflow

## Activation

1. Inventory visible MCP servers and exposed tools.
2. Call `scan_organization_tools` with tool names, descriptions, and tool names.
3. Call `get_organization_profile` to retrieve categories and source routing.
4. Refresh the profile on session start or when tool inventory changes.

## Environment dashboard

When asked for discovery or an inventory dashboard, automatically use the current
host's connected infrastructure, repository and observability MCP servers.
Do not ask the operator to copy credentials, write configuration or install CLIs.

1. Enumerate relevant visible tools. Exclude OpsPilot itself, private mail,
   personal files, arbitrary command tools and unrelated connectors.
2. For authorized sources, use native read-only inventory lists such as
   repositories, projects, services, clusters or dashboards. Respect the
   requested scope. Do not start a service, change credentials or run mutations.
3. Call `sync_mcp_inventory` once with the complete `sources` batch, one entry
   per source/tool. Supply `server`, exact `tool` and `items` containing only
   `name`, `kind`, optional `scope` and `detail` labels. Omit secrets, URLs,
   private content and raw responses. Cap each result at 500 and mark
   `partial: true` for truncation. Use `failed: true` on failed reads and
   only the server name for listed connections. Never invent observations.
   If working in this repo without OpsPilot registered, pipe the same sources
   array as JSON to `opspilot sync-mcp` on stdin.
4. Report the returned dashboard path, actual reads, source scopes and gaps.
   For direct server refresh only, call `discover_environment(only=["mcp"])`.
   Host results retain their previous timestamp until the next host sync.
   Include vendor CLIs only when requested.

## Monitoring and service dependencies

For a monitoring sync, include authorized service catalog, deployment health,
active alerts and service-map reads when available. Use the same server and
scope labels for related observations. Add `health` only for explicit signals.
For services include `depends_on` as an array of service names. For a measured
caller-to-callee edge use kind `Service dependency`, caller in `name` and
callee in `depends_on`. Never infer a call from shared names, deployment times
or co-location. Exclude trace contents and user identifiers.

Explain which connections are being polled and which rely on host refresh.
Treat a failed inventory read as a coverage gap. Affected callers are possible
impact, not confirmed outages. Do not execute remediation.

## Incident lifecycle

1. **Intake**: identify incident, affected service, severity, and start time.
2. **Activate**: call `bootstrap_incident_investigation`.
3. **Evidence**: use native MCP tools for alerts, deployments, metrics, traces, logs,
   tickets, repositories, infrastructure, and communication.
4. **Normalize**: record source, timestamp, service, kind, severity, deployment/change,
   external reference, and evidence ID.
5. **Deduplicate**: repeated observations are fingerprinted and reported as duplicates.
6. **Redact**: remove credentials, secrets, tokens, and customer-sensitive values.
7. **Correlate**: maintain evidence and hypotheses in separate structures.
8. **Mitigate**: propose actions but do not mutate external systems until approved.
9. **Resolve**: update lifecycle, owner, and action items.
10. **Report**: generate deterministic JSON and Markdown reports and an audit summary.

## Routing

Use the organization profile to select native tools:

- alert context: observability, ticketing, logging
- deployments: deployment, repository, observability
- metrics/traces: observability
- logs: logging and observability
- tickets: ticketing and communication
- code: repository and deployment
- infrastructure: cloud and deployment

## Safety

- Evidence collection is read-only by default.
- The `execute_mutation` tool has been removed; containment approval, rollback, and expiry require `OPSPILOT_APPROVER_KEY`.
- Never infer root cause from correlation alone.
- Never expose credentials or secrets in evidence or audit logs.
- Do not silently retry or mutate unknown external systems.
