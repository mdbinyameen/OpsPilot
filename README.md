# OpsPilot

OpsPilot builds a local dashboard from existing MCP connections. You can also include a Git checkout and authorized CLI sessions.
It also supports incident investigation, imported security findings and approval-gated
Kubernetes containment. This is beta software for one organization per installation.

## Install for a team

The dashboard and API run from one image. Until the first tagged release publishes it,
build it with `docker build -t opspilot .`, push it to your registry and set
`image.repository` and `image.tag`.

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

Open http://127.0.0.1:8000 and sign in with the token. OpsPilot can change only the
namespaces you list. Each must exist first. See [values.yaml](charts/opspilot/values.yaml)
for ingress, policies and PostgreSQL. For one machine, see [Docker](#docker).

## Identity and roles

| Role | Can |
|---|---|
| `viewer` | Read everything |
| `responder` | Also record incidents and evidence, and propose containment |
| `approver` | Also approve, reject and roll back containment |

**Tokens** identify one person or agent. The value is shown once and only its hash is stored.

```bash
opspilot token create triage-agent --role responder --days 90
opspilot token list
opspilot token revoke triage-agent
```

These commands write to the database in `OPSPILOT_DB`, so run them where the API runs. Use a
token as `OPSPILOT_API_KEY` in the CLI and MCP clients, or paste it into the dashboard. Creating
the first token turns authentication on. Revoking the last one turns it off again unless
`OPSPILOT_API_KEY` or single sign-on is set on the server.

**Single sign-on** uses OpenID Connect. Register the redirect address
`<OPSPILOT_PUBLIC_URL>/auth/callback` with your provider, then set:

| Variable | Value |
|---|---|
| `OPSPILOT_PUBLIC_URL` | Address people open, for example `https://opspilot.example.com` |
| `OPSPILOT_OIDC_ISSUER` | Provider issuer URL |
| `OPSPILOT_OIDC_CLIENT_ID`, `OPSPILOT_OIDC_CLIENT_SECRET` | Client credentials |
| `OPSPILOT_OIDC_APPROVER_GROUPS`, `_RESPONDER_GROUPS`, `_VIEWER_GROUPS` | Comma-separated group names. An account in none of them is refused. |
| `OPSPILOT_OIDC_ROLE_CLAIM` | Claim that lists groups. Default `groups`. |
| `OPSPILOT_OIDC_SCOPES` | Default `openid email profile` |

A session lasts four hours. Removing someone from a group takes effect at their next sign-in.

Nobody can approve a proposal made under their own name. The older `OPSPILOT_APPROVER_KEY` still
works, but it is shared and the name typed with it is not verified. Records show
`(shared key)`. Leave it unset once approvers have their own identity.

## Policies

Set `OPSPILOT_POLICY_DIR` to a directory of YAML files, or use `policies` in the Helm values.
Start from [examples/policies](examples/policies).

- `restrictions.namespace` lists allowed and denied namespaces. Patterns such as `team-*` work.
- `limits.blast_radius.max_resources` caps the pods one live action can affect.
- `requirements.production_approval` refuses the shared approver key for matching namespaces.

Policies are checked at proposal and approval, and never block a rollback. A misspelled or
unreadable policy stops the server from starting, or refuses the action if it breaks later.

## Slack approvals

1. Create a Slack app with an incoming webhook. Set `OPSPILOT_SLACK_WEBHOOK_URL`.
2. For buttons, enable Interactivity with the request URL `<OPSPILOT_PUBLIC_URL>/slack/actions`
   and set `OPSPILOT_SLACK_SIGNING_SECRET`.
3. Map Slack user IDs to names: `OPSPILOT_SLACK_APPROVERS=U012AB=ana@example.com,U034CD=lee@example.com`.
   Use the same names as their tokens or sign-on, so nobody can approve their own proposal.

Anyone else who presses a button is refused. Messages are not retried if Slack is unavailable.

## Operations

- **Database:** SQLite supports one API process. For more replicas set `OPSPILOT_DB` to a
  `postgresql://` URL and install `opspilot[postgres]`, which the image includes. Existing SQLite
  data is not migrated.
- **Backups:** `opspilot backup FILE` copies SQLite while the API runs. Use `pg_dump` for
  PostgreSQL. To restore SQLite, stop the API and replace the database file. Backups contain the
  session signing secret, so keep them private.
- **Metrics:** `GET /metrics` serves Prometheus text and needs a `viewer` token. Alert when
  `opspilot_containments_overdue > 0` or `opspilot_rollback_worker_up == 0` for five minutes, and on
  `opspilot_containments{status="rollback_failed"} > 0`.
- **Probes:** `/health` checks the process and `/ready` checks the database.

## Generate your first dashboard

Install from this checkout with Python 3.10 or newer. Run discovery from a
trusted project directory with trusted MCP settings. No cloud CLI is required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
opspilot init --only mcp
```

Open the printed file URL. The interactive report works offline without a web
server, Node.js or an incident. Search records, select a resource type or inspect
coverage by source. Missing tools, failed reads and incomplete reads are reported
separately. A successful read can legitimately return zero records.

### Use existing MCP connections

In an agent with the OpsPilot skill, ask **“Discover my connected infrastructure
tools and populate the OpsPilot dashboard.”** The host can use signed-in tools
without handing their credentials to OpsPilot. The skill calls
`sync_mcp_inventory` with a complete batch of inventory labels. Each sync replaces
the previous host batch. For a host without OpsPilot registered, the skill can
pipe the same JSON array to `opspilot sync-mcp` through stdin.

On first local launch with no snapshot, `opspilot serve` discovers MCP sources.
Use `--no-discover-mcp` to skip that step and the default local monitor.

| Connection | How discovery works |
|---|---|
| User-level Streamable HTTP | Reads enabled entries from supported Codex, Claude, Cursor and VS Code config files. Uses HTTPS or loopback HTTP with configured headers or bearer-token environment references. |
| Host-managed connections | The host reads authorized inventory. OpsPilot stores the labels, source tool and observation time. Saved results keep that time across direct refreshes. |
| User-level stdio | Listed automatically. To start a trusted local command explicitly, use `opspilot init --only mcp --stdio NAME`. Repeat the flag for multiple servers. |
| Project entries and legacy SSE | Listed only. Use the connected host to read inventory. OpsPilot does not execute commands from project files. |

Direct reads list MCP resource names without fetching their contents. OpsPilot
also calls supported inventory tools such as `list_repositories`, `list_services`
and `list_dashboards` only when marked read-only and callable without arguments.
See [supported readers](src/opspilot/mcp_inventory.py). Tool annotations come
from the server, so connect only to trusted services. The first page is read
with a 500-record cap per direct server. Additional pages and unsupported
arguments are flagged. OAuth sessions held by another host are not imported.
Use the same working directory or absolute `OPSPILOT_DB` across clients.

### Continuous monitoring and dependency analysis

```bash
opspilot serve --port 8001 --monitor-seconds 60
```

The loopback CLI starts a read-only monitor by default. Each cycle checks
supported direct HTTP servers and rereads configuration, then waits 60 seconds.
The monitor runs while the API is running, even with no browser open. The
Environment view refreshes from the API every ten seconds. Offline HTML is
a point-in-time report. The last 120 MCP check summaries stay in SQLite and
the dashboard shows up to 24. Keep one monitoring process per database.

- Set `--monitor-seconds 0` to disable polling. The minimum positive delay is
  five seconds. For standalone Uvicorn or container deployments, explicitly
  set `OPSPILOT_MONITOR_SECONDS` and make trusted server settings available.
- To repeatedly start a trusted user-level stdio command, add
  `--monitor-stdio NAME` for each selected server. The command runs each cycle.
  Project commands and other listed-only connections stay inactive.
- Connections managed by the AI host require another `sync_mcp_inventory` batch
  to refresh. Their timestamps do not advance during direct checks. After 15
  minutes OpsPilot flags overdue reports and excludes stale health from impact
  analysis. Vendor CLI inventories are not continuously rerun.
- Sources can supply `list_services` records with `depends_on`, `dependencies` or
  `dependsOn`, or `list_service_edges` and `list_service_dependencies` pairs
  using caller/callee, source/target or parent/child. The same read-only tool
  restrictions apply. Git inventory also reads Compose `depends_on` declarations.
- Host inventory supports service `health` and a `depends_on` array of names.
  Give related records the same server and scope. Service names match exactly.
  A chain of callers indicates potential impact. Only explicit links are used.

Risks include failed or partial inventory reads, stale reports, active alerts,
unhealthy services, replica shortfalls, unverified dependencies and a detected
cycle per scope. A missing service can mean limited visibility. The monitor
does not remediate issues or establish root cause.

### Optional local CLI inventory

Run `opspilot init` to combine MCP with the following CLI sources.

| Source | Default scope |
|---|---|
| Git | Current checkout, tracked manifests, GitHub workflows and root Compose service declarations |
| GitHub CLI | Signed-in account's repositories. Use `--github-org NAME` for a specific organization. |
| Docker | Container names and states in the active context |
| kubectl | Selected context and deployments across namespaces, subject to list access |
| AWS CLI | EC2 instances in the active account and region |
| Azure CLI | Resources in the active subscription |
| Google Cloud CLI | Compute instances in the active project |

```bash
opspilot init --only git
opspilot init --only gh --github-org YOUR_ORG
opspilot init --only docker --only kubectl
```

Additional source keys are `aws`, `az` and `gcloud`. Each run replaces the last
snapshot, including restricted runs. The limit is 500 displayed records per CLI
and 15 seconds per command. Use the same working directory or absolute
`OPSPILOT_DB` path for the CLI, API and MCP. The default files are `opspilot.db`
and `opspilot-environment.html`. Keep both private because they contain resource
names. Run discovery again and reload to refresh. The browser does not run commands.

The MCP tool `discover_environment` accepts `only=["mcp"]` for direct discovery.
The host bridge projects only resource labels. Never put credentials or sensitive
content into inventory fields.

## Run the full incident dashboard

From the repository root, start the API with Python 3.10 or later.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
opspilot serve
```

A source checkout does not include the built dashboard. Run `npm ci && npm run build` in
`web/` once and `opspilot serve` serves it at http://127.0.0.1:8000. To develop the dashboard,
start Vite in another terminal instead.

```bash
cd web
npm ci
npm run dev -- --host 127.0.0.1
```

Open the URL printed by Vite (usually http://127.0.0.1:5173). The default API
is http://127.0.0.1:8000. Set `VITE_OPSPILOT_API` before starting Vite to use
another API. Read the [key warning](#web-ui-key-warning) before configuring authentication.

| Dashboard area | What you can do |
|---|---|
| Environment | Read the most recent discovery snapshot from the same database. |
| Incidents | Create, search, filter and update records. Filters and counts cover the current page of up to 100 incidents. |
| Investigation | Add observations, link hypotheses to evidence, track assigned actions, inspect the audit log and download JSON or Markdown. |
| Security inventory | Inspect imported CVEs, affected assets, SBOM components and cryptography inventory. The dashboard matches supplied asset IDs. |
| Containment | Review proposals, their dry-run or live mode and rollback deadlines. Approvers can approve, reject and roll back. |

Start with an incident, add a service observation, then open **Hypotheses** to
link it. Save changes to incident details before switching views. Use **Refresh**
to pick up records submitted by other clients. The incident queue starts empty.
For synthetic records, run `opspilot-demo` in an activated environment. This writes sample records into the configured API.

[View the incident queue](docs/dashboard.png) · [View an example investigation](docs/investigation.png)

## Standalone source and TLS checks

```bash
(cd pqcheck && go build -o pqcheck .)
./pqcheck/pqcheck ./examples/vulnerable-app --format markdown --output pqcheck-report.md
```

`pqcheck` checks source patterns and can inspect a TLS handshake. Its score is
heuristic. TLS inspection skips certificate verification, so an unverified-chain
finding alone cannot establish a trust failure. An image name produces a reminder
to run an external scanner. The `--push` option writes an asset and, for TLS
targets, cryptography inventory. It does not upload the full source findings.

[![CI](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## Where the data comes from

An operator, script or MCP client supplies incident observations and security
inventory. CLI discovery is separate from the scanner inventory. It does not run scanners or monitor infrastructure in the background. The MCP tool inventory depends on
the host passing its available tools to OpsPilot.

## Validation thesis

Before expanding features, OpsPilot is testing one hypothesis:

> Infra teams will try an approval-gated undo mechanism when an automated change can
> hurt production, but need confidence that the rollback restores the previous state.

The current prototype supports scale-to-zero and namespace deny-all NetworkPolicy
containment. See [containment behavior](#containment-behavior) for what is verified.
It does not provide a keep/change TTL renewal workflow.

## Import scanner evidence

The importer reads Syft JSON artifacts, CycloneDX JSON components and Trivy
JSON vulnerabilities. Supply a matching asset ID to see its registered owner
and exposure in **Security inventory**. Other formats require conversion to
the [API schemas](http://127.0.0.1:8000/docs). A vendor advisory ID alone does
not establish exploitation. Supply confirmed exploitation status through the API.

```bash
python scripts/ingest_security_evidence.py --asset-id checkout-api \
  --sbom opspilot-sbom.cyclonedx.json --findings trivy-results.json
```

The optional `--tls-host` runs testssl.sh and records an endpoint for inventory.
The importer does not parse its individual findings.

## MCP workflow

OpsPilot exposes incident, evidence, security, cryptographic-readiness, and
organization-wiring tools through MCP.

- `sync_mcp_inventory`
- `discover_environment`
- `scan_organization_tools`
- `bootstrap_incident_investigation`
- `add_security_asset`
- `add_vulnerability`
- `add_sbom`
- `add_crypto_asset`
- `security_summary`
- `add_claim`
- `generate_report`
- `get_audit_log`
- `propose_containment_action` - propose a dry-run Kubernetes containment plan; it cannot approve or execute

The canonical skills are in:

- `.agents/skills/opspilot/SKILL.md`
- `.agents/skills/opspilot-security/SKILL.md`
- `.github/skills/opspilot/SKILL.md`
- `.claude/skills/opspilot/SKILL.md`

## CLI and MCP

With the API running, use the activated Python environment in another terminal.

```bash
opspilot create "Checkout latency spike" --severity high
opspilot list
```

Configure `opspilot-mcp` as a stdio server in your MCP client.

## Vulnerable sandbox

A deliberately weak target is available in `examples/vulnerable-app`. It contains
old Python dependencies and an RSA-1024 demo key generation step. Use it only in
an isolated container for demonstration and scanner testing.

```bash
docker build -t opspilot-vulnerable-demo examples/vulnerable-app
./pqcheck/pqcheck ./examples/vulnerable-app
```

## Security and PQC readiness

OpsPilot records:

- Asset and deployed-version inventory
- SBOM components and scanner findings
- CVEs and known-exploitation status
- Internet-facing and affected-service blast radius
- Cryptographic assets, algorithms, keys, and endpoints
- Migration status and ownership

It does **not** claim a service is patch-free or quantum-safe without verified evidence.
See [SECURITY.md](SECURITY.md) for the security policy.

## Install for Copilot, Claude, or Codex

VS Code MCP configuration:

```json
{
  "servers": {
    "opspilot": {
      "type": "stdio",
      "command": "opspilot-mcp",
      "env": { "OPSPILOT_URL": "http://127.0.0.1:8000" }
    }
  }
}
```

Claude-compatible and Codex-compatible project configuration is included in
`.mcp.json`. The skills are under `.agents/skills`, `.claude/skills`, and
`.github/skills`.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/environment` | Read the latest local snapshot |
| GET | `/health`, `/ready`, `/metrics` | Process, database and Prometheus status |
| GET / POST | `/incidents` | List / create incidents |
| POST | `/incidents/{id}/events` | Add evidence |
| GET | `/incidents/{id}/evidence` | List deduplicated evidence |
| GET | `/incidents/{id}/audit` | Read audit trail |
| GET / POST | `/security/assets` | Record an asset |
| GET / POST | `/security/vulnerabilities` | Record a CVE finding |
| GET / POST | `/security/sbom` | Record an SBOM |
| GET / POST | `/security/cryptography` | Record cryptographic readiness |
| GET | `/security/summary` | Prioritized security summary |
| GET | `/incidents/{id}/report` | JSON report |
| GET | `/incidents/{id}/report.md` | Markdown report |
| GET | `/containment` | List proposal status without command output or rollback payloads |
| POST | `/containment/propose` | Propose an evidence-linked Kubernetes containment action |
| GET | `/containment/{id}` | Inspect containment status |
| POST | `/containment/{id}/approve` | Human-approved dry-run or live execution |
| POST | `/containment/{id}/reject` | Reject a pending proposal |
| POST | `/containment/{id}/rollback` | Roll back executed containment, or retry a failed rollback |
| POST | `/containment/sweep-expired` | Roll back expired executions now, including records from older versions |

## Web UI key warning

A `VITE_OPSPILOT_API_KEY` value is compiled into browser JavaScript and can be read by
anyone who loads the page. It is suitable only for local or trusted-network use. Do not
place `OPSPILOT_APPROVER_KEY` in the web app or `VITE_*` configuration. For shared
deployments, use the dashboard served by the API, which has its own sign-in.

> OpsPilot's strongest current niche is approval-gated infrastructure containment,
> not replacing HolmesGPT or production CVE/SBOM scanners. It is an evidence-first
> working prototype and a candidate portfolio project until engineers validate demand.

## API-key behavior

By default, `OPSPILOT_API_KEY` is unset and the API accepts unauthenticated requests on
loopback. `opspilot serve` refuses any other listen address until that key, a token or
single sign-on exists.
Starting Uvicorn directly bypasses that check. Browser access is limited to the local
Vite origins unless `OPSPILOT_CORS_ORIGINS` lists others, separated by commas. Incident, report, security, and containment
operations become authenticated when `OPSPILOT_API_KEY` is set. The signed webhook
endpoint remains protected by `OPSPILOT_WEBHOOK_SECRET` independently.

`OPSPILOT_APPROVER_KEY` is required for containment approval, rollback, and expiry
and must differ from `OPSPILOT_API_KEY`. Run the API behind a private network or
reverse proxy before exposing these operations.

## Docker

```bash
export OPSPILOT_API_KEY="$(openssl rand -hex 32)"
export OPSPILOT_APPROVER_KEY="$(openssl rand -hex 32)"
docker compose up --build
```

Compose requires both keys. Store them, because clients and approvers need them. The API
and dashboard are on port 8000 and SQLite data persists in a named volume. Optional settings can
go in a `.env` file. Live containment also needs a kubeconfig mounted at
`/home/opspilot/.kube/config`.

The container no longer runs as root. Once, before upgrading an existing volume, run:

```bash
docker compose run --rm --user root --entrypoint chown api -R 10001:10001 /data
```

The `OPSPILOT_APPROVER_KEY` must differ from `OPSPILOT_API_KEY`. Containment
approval, rollback, and the expiry sweep require `X-Approver-Key` in addition
to `X-API-Key`. The MCP proposal tool cannot approve or execute containment.

## Containment behavior

```bash
opspilot contain-status ID
opspilot contain-approve ID YOUR_NAME --live
opspilot contain-rollback ID YOUR_NAME
opspilot contain-reject ID YOUR_NAME
```

- **Cluster:** each proposal records the current kubectl context. Execution and rollback use
  that context even if the kubeconfig changes later.
- **Execution:** OpsPilot saves the rollback plan and deadline first, runs the command, then
  reads the cluster to confirm the result. Only one concurrent approval can execute.
- **Expiry:** the running API checks deadlines every 30 seconds. Set
  `OPSPILOT_SWEEP_SECONDS` to change this, or 0 to disable it. No rollback happens while the
  API is stopped. Overdue ones run when it starts again.
- **Rollback:** scale-to-zero must return to its previous replica count and finish its rollout.
  Quarantine requires its NetworkPolicy to be absent. This does not test application behavior.
- **Failures:** `rollback_failed` is retried on every check. If someone changed the replica
  count meanwhile, OpsPilot leaves it alone and needs an operator to resolve it.
- **Quarantine:** NetworkPolicy blocks traffic only if the cluster network plugin enforces it.
- **Older records:** containment approved before this version is not rolled back automatically.
  Use `contain-rollback`.

`GET /health` reports `rollback_worker` as `ok`, `starting`, `error` or `disabled`.

## Safety

- Evidence collection is read-only by default.
- Incident edits write directly to the API. Containment approval and rollback require the separate approver key. The running API rolls back expired containment automatically.
- New event messages undergo pattern-based redaction. Keep secrets out of all inputs. Existing records are not rewritten.
- Raw claims remain separate from observed evidence.
- Correlation is not proof of causation or exploitability.
- One installation serves one organization. Every signed-in user can read every record.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest
ruff check .

cd web
npm install
npm run build
```

## Roadmap

See [ROADMAP.md](ROADMAP.md). Near-term priorities:

- Official MCP discovery examples
- Asset-to-SBOM-to-CVE matching
- Ticket and runbook delivery
- Certificate and KMS/HSM crypto-agility inventory
- Multi-tenancy
- Long-term evidence retention

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
and [SECURITY.md](SECURITY.md). Use synthetic operational data in examples.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Shift handoff

Run `opspilot follow-ups` for open actions across all incidents, including resolved
ones. Use `--owner "Team A" --overdue` for a team's late work or `--unassigned`
to find ownership gaps. Owner matching ignores case and surrounding spaces.

The CLI returns JSON from `GET /follow-ups` using the existing API key settings.
Counts cover all filtered matches before pagination. Use `--limit 50 --offset 50`
for the second page of 50. Earliest deadlines come first, unscheduled tasks last.
Dates without a time zone use UTC. Each request evaluates deadlines at its own
`as_of` timestamp, so results may change between pages.
