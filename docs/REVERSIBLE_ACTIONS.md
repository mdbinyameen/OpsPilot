# Reversible actions operator guide

## Safety contract

- A proposal captures the target identity, resource version, previous desired replica count, intended value, ownership marker and exact inverse fields. The digest covers the immutable proposal and plan; approval requires that exact digest.
- Plans expire after 30 minutes. A stale target revision requires a new proposal. Preview-only Kubernetes actions never connect to a cluster and cannot become live by approval.
- A separate human credential authorizes approval, reject, keep, extend, rollback and manual sweep. With the shared approver key the operator name is self-reported and recorded as `(shared key)`. A named approver token or single sign-on records a verified identity, and nobody can approve their own proposal. MCP agents receive only the agent key.
- Live execution is blocked unless explicitly configured, the API requires authentication, and the expiry worker is healthy.
- The execution journal and deadline are committed before I/O. On restart, uncertain execution is **not repeated**; the worker attempts safe compensation. Rollback writes also have persistent intent.
- At expiry the worker processes the action; retryable provider failures use bounded exponential backoff (up to ten attempts, capped at five minutes between automatic retries). Drift, ambiguous state or exhausted retries becomes `needs_attention`. Inspect and resolve with your operator runbook. Never assume that expiry means rollback succeeded.
- Verify UID and marker ownership and replica count before restoring; generation or simulation revision detect spec drift. Compare-and-set protects writes from intervening changes.
- OpsPilot refuses a replica count that a HorizontalPodAutoscaler would override. Scaling to zero is allowed, because Kubernetes pauses the autoscaler until replicas are restored. Deployments scaled by KEDA are refused.
- Argo CD and Flux are detected and shown as a warning in the plan. If Git sets the replica count, they may undo the change within seconds; the action then ends as `rolled_back`. To make a change last, pause automatic sync first. Argo CD installations that track resources only by the `app.kubernetes.io/instance` label are detected through field ownership, which client tools can rewrite. Other GitOps tools are not detected.
- Replica readiness is available separately from configuration verification. Neither proves application health, preserves ephemeral storage, restores deleted pods or reverses dependent side effects. Scaling down is disruptive.

## Local HTTP example

Use the dashboard or CLI to create incident evidence, then prepare the demo:

```bash
opspilot contain-propose INCIDENT_ID demo-web demo/web EVIDENCE_FINGERPRINT "Temporary test scale-down" --replicas 0 --ttl-minutes 1 --execute
opspilot contain-approve ACTION_ID on-call
opspilot contain-status ACTION_ID
opspilot contain-audit ACTION_ID
```

`--execute` prepares a plan that can mutate the selected provider after human approval; it does not execute anything itself. By default proposals are dry-run. The CLI prints the exact plan and requests the separate approver key interactively. Use `opspilot contain-keep`, `contain-extend`, `contain-rollback`, and `contain-reject` as appropriate.

## Disposable Kubernetes cluster

Install and configure kubectl locally; use a dedicated disposable cluster and namespace. Never use a production context for your first test. Set a kubectl context name explicitly (or `in-cluster` to use the pod's service account, as the Helm chart does) and a comma-separated namespace allowlist:

```bash
export OPSPILOT_ENABLE_LIVE=true
export OPSPILOT_KUBE_CONTEXT=kind-opspilot-test
export OPSPILOT_KUBE_NAMESPACES=opspilot-sandbox
export OPSPILOT_API_KEY='replace-with-random-agent-key'
export OPSPILOT_APPROVER_KEY='replace-with-different-random-human-key'
opspilot serve
```

The operator must create the test namespace and Deployment before proposal. OpsPilot needs `get` and `patch` on the selected Deployment, and `list` on autoscalers in its namespace. Without `list`, live proposals and approvals are refused; rollback still works. Example namespace-scoped Role (replace the namespace/name with your disposable test target and bind to your dedicated account, not cluster-admin):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: opspilot-scale-test
  namespace: opspilot-sandbox
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    resourceNames: ["web"]
    verbs: ["get", "patch"]
  - apiGroups: ["autoscaling"]
    resources: ["horizontalpodautoscalers"]
    verbs: ["list"]
```

A Kubernetes Deployment patch permission can modify other Deployment fields if used outside OpsPilot. The agent must not have that credential. Restrict access to the host and API, use admission policy where appropriate, and rotate keys. Do not expose the service on the public Internet.

Use the same CLI example as above with `opspilot-sandbox/web`, `--action-type k8s_scale`, and a desired replica count. Review resource identity, current and requested replica counts, and inverse. The preview is deliberately stale if the Kubernetes object version changes. Re-propose after the workload settles.

## API endpoints

| Method | Path | Role |
|---|---|---|
| POST | /containment/propose | Agent |
| GET | /containment | Agent |
| GET | /containment/{id} | Agent |
| GET | /containment/{id}/audit | Agent |
| GET | /containment/{id}/state | Agent |
| GET | /containment/demo-target | Agent |
| POST | /containment/{id}/approve | Human; body approver + plan_digest |
| POST | /containment/{id}/reject | Human; body operator |
| POST | /containment/{id}/rollback | Human; query operator |
| POST | /containment/{id}/keep | Human; body operator |
| POST | /containment/{id}/extend | Human; body operator + minutes |
| POST | /containment/sweep-expired | Human; optional manual recovery sweep |

Use `X-API-Key` for agent requests when configured; human operations also require `X-Approver-Key`, unless the token or session has the approver role. The internal worker uses neither HTTP nor a stored human credential. Every evidence fingerprint must identify recorded evidence belonging to the incident. Evidence links establish provenance, not truth or permission.

## State, recovery and deployment

Database and worker-lock files must be on a durable local volume. With SQLite, start exactly one ASGI process with lifespan enabled. With PostgreSQL several may run. Back up data before upgrading or changing configuration. On startup the worker acquires a database lock so a second API instance fails instead of competing for recovery. Avoid deleting the database while changes are active. The worker stops when the API stops; it processes overdue actions after restart. Monitor worker health and `needs_attention` records. Keep is permanent for that lease; a later restoration requires a fresh, separately approved plan.

Legacy proposals without a digest cannot be approved; re-propose them. Legacy executed records are surfaced for manual attention rather than replaying unsafe old commands. Review and resolve old live actions before upgrading. The previous namespace quarantine was intentionally disabled because additive NetworkPolicies cannot guarantee isolation.

The audit table is transactionally written with state transitions but is **not tamper-resistant**. A privileged database owner can change it. It does not have immutable audit exports, cloud/Terraform mutation providers or general-purpose rollback.

## Provider extension

The `ScaleProvider` interface in `containment.py` isolates snapshot reads and typed compare-and-set mutations. Additional resources require a resource-specific model, immutable plan and explicit inverse, ownership and concurrency preconditions, uncertain-outcome recovery tests, least-privilege permissions and verification. Do not accept agent-supplied shell commands or treat arbitrary Terraform plans as reversible.
