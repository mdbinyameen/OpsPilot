# Architecture

OpsPilot is a self-hosted application for one organization.

```text
Agent / MCP skill / existing organization MCP servers
          |
          v
      FastAPI
          |
          v
  Normalized evidence + audit store (SQLite or PostgreSQL)
          |
          v
 Correlation + report engine
          |
     +----+----+
     |         |
   CLI      React UI
```

## Design principles
- Core incident capture and reporting must work without an AI provider.
- Correlation is transparent and based on timestamps and explicit metadata.
- Reports distinguish recorded facts from hypotheses.
- Integrations should be adapters, not hard dependencies.
- Sensitive operational data should remain under operator control.

## Deployment

One process serves the API, the dashboard and the rollback worker. SQLite supports a single
process. PostgreSQL supports several: every status change is a compare-and-set in the database,
and rollback is safe to repeat, so replicas do not need leader election.

## Current limitations
There is no multi-tenancy, evidence retention policy or PostgreSQL migration from SQLite.
Slack messages are sent once. Put the API behind TLS.

## Agent orchestration flow

```text
Visible MCP tools
      |
      v
Organization discovery -> capability profile -> source routing
      |
      v
Read-only evidence collection -> normalization -> redaction -> dedupe
      |
      v
Incident timeline -> hypotheses/claims -> approval-gated actions
      |
      v
Audit log + deterministic report
```

Fallback HTTP/CLI adapters are optional. Official organization MCP servers remain
preferred. The agent must never mutate external systems without explicit approval.
