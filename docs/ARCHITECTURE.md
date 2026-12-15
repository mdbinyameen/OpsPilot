# Architecture

OpsPilot v0.1 is a local-first, single-instance application.

```text
Agent / MCP skill / existing organization MCP servers
          |
          v
      FastAPI
          |
          v
  Normalized evidence + audit store (SQLite)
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

## Current limitations
The original local MVP does not provide multi-tenancy, distributed storage, high availability, or production-grade external queueing. API key protection and incident audit storage are available; full role-based access and retention policies remain roadmap work.
Do not expose the API directly to the public internet. SQLite is intended for
local evaluation and small deployments.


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
