# Architecture

OpsPilot is a self-hosted service for one organization. No AI provider is required.

```text
 Agent / CLI / MCP       Human operator / CLI / dashboard
          |                           |
          +------ FastAPI + keys -----+
                         |
             ReversibleActions service
                         |
              serialized transitions
              /           |          \
        evidence      SQLite       provider
         ledger       journal       /    \
                    + audit       demo  Kubernetes
                         |
                 lifespan expiry worker
```

## Lifecycle
An evidence-linked typed proposal snapshots resource identity and prior state. The digest binds the exact plan to approval. An execution intent, actor and deadline are stored atomically with the audit entry **before** provider I/O. A provider compares resource identity and version and changes only supported fields. The response and configuration status are recorded; a separate state check reports observed replica readiness.

The worker scans persistent leases and in-flight actions on startup and periodically. It serializes with human operations, never blindly repeats an uncertain mutation, checks ownership and drift before compensation, and records retries or manual-attention outcomes. With SQLite, a lock held for the lifespan prevents two service processes working on the same database. With PostgreSQL, an advisory lock serializes each operation across replicas. This is not a distributed transaction.

The demo adapter provides durable, deterministic simulated replica changes. The live adapter uses explicit Kubernetes context, namespace allowlist and fixed JSON Patch operations. An annotation identifies the action; rollback restores the old replica count and original marker. A kept action leaves a historical marker that a subsequent approved change may replace. Namespace quarantine is disabled because NetworkPolicy cannot guarantee isolation.

## Evidence
Existing agents and scanners can send incidents, evidence and findings; normalization, deduplication, heuristic redaction, claims and report generation are retained. Read integrations are operator-configured and must be trusted.

## Boundaries
Keep agent and approver credentials separate. Named tokens and single sign-on record who acted; the shared approver key does not verify the name typed with it. Do not give an agent direct access to the database, kubeconfig or approval credentials. The audit log is not tamper-resistant. There is no multi-tenancy: every signed-in user can read every record. Put the API behind TLS. See [operator guide](REVERSIBLE_ACTIONS.md) for recovery and safety limits.
