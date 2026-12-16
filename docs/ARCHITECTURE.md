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


## Reversible action lifecycle

```text
Agent proposal + evidence
          |
          v
Validate target and guardrails
          |
          v
Capture pre-change state + inverse plan
          |
          v
Independent human approval
          |
          v
Constrained adapter executes action
          |
          v
Persist outcome + rollback deadline
          |
          +---- operator rollback
          |
          +---- external scheduler -> expiry sweep
```

The current expiry endpoint is a worker entry point, not a scheduler. Operators must arrange an external scheduler and monitor failed sweeps. Rollback is a compensating action and may fail if the target has changed or dependencies are unavailable. Kubernetes NetworkPolicies are additive; a deny-all policy does not necessarily override other policies that allow traffic. Treat namespace quarantine as experimental until effective policy is verified in the target cluster.
