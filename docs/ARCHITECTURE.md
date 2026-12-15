# Architecture

OpsPilot v0.1 is a local-first, single-instance application.

```text
Telemetry / operator / CLI
          |
          v
      FastAPI
          |
          v
  IncidentStore (SQLite)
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
The MVP does not provide authentication, authorization, multi-tenancy, durable
queueing, distributed storage, high availability, or production-grade audit logs.
Do not expose the API directly to the public internet. SQLite is intended for
local evaluation and small deployments.
