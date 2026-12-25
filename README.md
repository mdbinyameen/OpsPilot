# OpsPilot

**Review the change. Approve the inverse. Revert by default.**

OpsPilot is an open-source, self-hosted safety layer for AI agents making infrastructure changes. Before an agent changes a supported resource, see the intended mutation and captured prior state. A human approves that exact plan. A timed lease attempts to restore the prior state unless a human keeps or extends the change.

> Beta: OpsPilot is ready for trials on test clusters. It has not been certified or independently reviewed for production. Rollback restores supported configuration fields, not lost data, external side effects or application health.

[![CI](https://github.com/mdbinyameen/OpsPilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mdbinyameen/OpsPilot/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## Try it in 60 seconds — no Kubernetes or AI required

Requirements: Python 3.10+ and pip. 

```bash
git clone https://github.com/mdbinyameen/OpsPilot.git
cd OpsPilot
python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e .
opspilot demo
```

The offline demo uses an isolated temporary database. It shows a fictional service with three replicas, asks for approval, scales the simulated target to zero, advances the demo clock to expiry and restores three replicas. It prints the audit history. Nothing connects to real infrastructure.

## Run the API and dashboard

Configure distinct API and approver keys. Example (replace these values with random secrets before use outside a disposable local demo):

```bash
export OPSPILOT_API_KEY=local-demo-agent
export OPSPILOT_APPROVER_KEY=local-demo-human
opspilot serve
```

Windows PowerShell: use `$env:OPSPILOT_API_KEY="local-demo-agent"` and `$env:OPSPILOT_APPROVER_KEY="local-demo-human"` instead of `export`.

A release wheel or the container image already includes the dashboard at http://127.0.0.1:8000.
In a source checkout, build it once with Node.js 20+:

```bash
(cd web && npm ci && npm run build)
```

Sign in with the agent key, open **Reversible actions**, enter the approver key and your name,
and create a demo proposal. Inspect its before, after and rollback state, then approve it and watch
the one-minute expiry. You can also keep, extend or roll back. Restarting the API does not erase the
persisted deadline. [View the incident queue](docs/dashboard.png) or
[an example investigation](docs/investigation.png).

For the container, copy `.env.example` to `.env`, set two distinct keys, then run
`docker compose up --build`. It binds to the host loopback address and stores its database in a
named volume. The container no longer runs as root. Before upgrading a volume from v0.2.0, run once:

```bash
docker compose run --rm --user root --entrypoint chown api -R 10001:10001 /data
```

## Install for a team on Kubernetes

```bash
kubectl create namespace opspilot
kubectl create secret generic opspilot-env -n opspilot \
  --from-literal=OPSPILOT_API_KEY="$(openssl rand -hex 32)"
helm install opspilot charts/opspilot -n opspilot \
  --set existingSecret=opspilot-env \
  --set 'containment.namespaces={staging}'
kubectl exec -n opspilot deploy/opspilot -- \
  opspilot token create you@example.com --role approver
kubectl port-forward -n opspilot svc/opspilot 8000:8000
```

Open http://127.0.0.1:8000 and sign in with the token. OpsPilot can change Deployments only in the
namespaces you list, which must already exist. An empty list keeps live changes off. See
[values.yaml](charts/opspilot/values.yaml) for ingress, policies and PostgreSQL, and the
[operations guide](docs/OPERATIONS.md) for sign-on, Slack, backups and metrics.

## What works

| Capability | Status |
|---|---|
| Agent proposals from MCP, REST or CLI | Supported |
| Exact, evidence-linked before/after/inverse plan with SHA-256 digest | Supported for executable plans |
| Separate approver credential; no dry-run promotion | Supported |
| Named tokens, OpenID Connect sign-on, viewer, responder and approver roles | Supported |
| Enforced namespace, size and named-approver policies | Supported |
| Slack approval buttons bound to the plan shown | Experimental; not yet tested against a live workspace |
| PostgreSQL, several replicas, Prometheus metrics, SQLite backup | Supported |
| Persistent no-cluster simulation | Supported |
| Automated expiry, manual rollback, keep, extend, reject | Supported |
| Recovery after restart; bounded retries and manual-attention states | Supported |
| Kubernetes Deployment scale to an explicit replica count | Experimental; explicit opt-in and namespace allowlist |
| Kubernetes UID + resource-version compare-and-set, ownership marker and spec drift detection | Supported in adapter; validate in kind before use |
| Replica readiness check and action audit history | Supported; does not prove application health |
| Cloud, Terraform, arbitrary shell, namespace quarantine | Not supported for mutation |

OpsPilot complements incident investigation tools and scanners; it does not replace HolmesGPT, Trivy, Grype, Grafana, or a comprehensive enterprise policy gateway. The focus is the lifecycle of supported reversible actions.

## How it works

```text
Agent proposal + evidence
   -> snapshot target and prepare inverse
   -> human approves plan digest
   -> save execution intent and deadline
   -> compare-and-set typed mutation
   -> read outcome and persist
   -> rollback automatically at expiry, or human keeps / extends / rolls back
   -> verify restored configuration, retry transient errors, surface drift
```

A local worker starts with the API, processes overdue leases and resumes persisted in-flight work. With SQLite, only one process may hold the database worker lock, and the file must not be on a shared network filesystem. PostgreSQL supports several replicas. A crash, outage, inaccessible target, target drift or lost database can prevent timely rollback. Monitor `/metrics` and the action list; recover manually when needed.

## Kubernetes test-cluster setup

Read [the reversible-action operator guide](docs/REVERSIBLE_ACTIONS.md) before enabling live changes. It describes required RBAC, explicit context/namespace allowlisting, state verification, recovery and the legacy migration path.

## Agent integration

Configure any MCP-capable client with a `responder` token or the agent key only. For example:

```json
{
  "mcpServers": {
    "opspilot": {
      "command": "opspilot-mcp",
      "env": {
        "OPSPILOT_URL": "http://127.0.0.1:8000",
        "OPSPILOT_API_KEY": "<a responder token>"
      }
    }
  }
}
```

The agent can create incidents, add evidence, propose typed actions and inspect plans. It has no approval, keep or rollback tool. Never give it the approver credential, host database access or independent infrastructure-writer credentials: OpsPilot cannot prevent agents bypassing its API.

CLI: [reference](docs/CLI.md). HTTP: [OpenAPI](http://127.0.0.1:8000/docs). Architecture: [design](docs/ARCHITECTURE.md).

## Environment inventory

`opspilot init --only mcp` builds an offline inventory from your existing MCP connections. See
[environment discovery and monitoring](docs/ENVIRONMENT.md).

## Existing incident, security, SBOM and PQC workflows

The original evidence ledger, signed webhooks, investigation reports, configurable read adapters, security inventory and standalone Go `pqcheck` scanner are retained. See [evidence and scanner workflows](docs/EVIDENCE.md) and [security policy](SECURITY.md).

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest
cd web
npm ci
npm run build
```

The disposable kind integration test runs separately in CI. Local unit tests simulate Kubernetes patch responses, state races and recovery; they don't prove real-cluster behavior.

## Contributing

See [roadmap](ROADMAP.md), [contributing](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md) and [security](SECURITY.md). Please use synthetic data and disposable test clusters.

Apache-2.0 · [LICENSE](LICENSE).

## Shift handoff

Run `opspilot follow-ups` for open actions across all incidents, including resolved
ones. Use `--owner "Team A" --overdue` for a team's late work or `--unassigned`
to find ownership gaps. Owner matching ignores case and surrounding spaces.

The CLI returns JSON from `GET /follow-ups` using the existing API key settings.
Counts cover all filtered matches before pagination. Use `--limit 50 --offset 50`
for the second page of 50. Earliest deadlines come first, unscheduled tasks last.
Dates without a time zone use UTC. Each request evaluates deadlines at its own
`as_of` timestamp, so results may change between pages.
