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
