# OpsPilot

## Standalone entry point: `pqcheck`

**A one-command quantum and supply-chain readiness scanner.**

```bash
pqcheck ./my-repo
pqcheck nginx:latest
pqcheck https://example.com
```

It produces a scorecard, detects obvious classical-crypto and legacy-TLS patterns,
and exports JSON or Markdown for CI and pull-request comments.

```bash
go run ./pqcheck ./your-project --format markdown --output pqcheck-report.md

# Push measured evidence into a running OpsPilot instance
pqcheck ./your-project --push http://127.0.0.1:8000 --asset-id prod-api --format json
```

Use this repository's `.github/workflows/pqcheck-demo.yml` as the PR-gate example.


**An approval-gated infrastructure containment prototype for AI coding agents.**

> **Current position:** OpsPilot is a portfolio/research prototype, not a replacement
> for HolmesGPT, Trivy, Grype, or an agent policy gateway. Its strongest experimental
> value is proving that an agent can propose a reversible infrastructure change,
> a human approves it, and the system records an inverse rollback path.

## Demo

A VHS terminal recording can be generated with:

```bash
vhs demo.tape
```

The generated `docs/demo.gif` should show the vulnerable sandbox build, source scan,
and explicit OpsPilot evidence push.


[![CI](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

OpsPilot gives Copilot, Claude, Codex, and other MCP-capable agents a shared
workflow for answering: **what is affected, what evidence supports that claim,
what should happen next, and who owns the action?**

It connects to the tools an organization already uses. It does not replace
Grafana, Splunk, Jira, ServiceNow, Kubernetes, cloud consoles, or scanners.

## Master use case: CVE blast radius

When a known-exploited vulnerability becomes public, engineering teams need to
move from panic to evidence quickly:

1. Identify deployed versions and internet-facing assets.
2. Import SBOM and vulnerability findings from existing scanners.
3. Correlate affected services, repositories, owners, and deployments.
4. Separate confirmed facts from hypotheses.
5. Record compensating controls and remediation actions.
6. Produce a reproducible incident and executive summary.

```bash
opspilot serve
python scripts/demo_security.py
```

## Secondary use case: incident orchestration

The same evidence ledger also coordinates operational incidents across logs,
metrics, traces, deployment changes, tickets, repositories, and chat context.

## Why OpsPilot

- **Organization-aware:** inventories MCP tools already visible to the agent.
- **Vendor-neutral:** use existing scanners and MCP servers.
- **Evidence-first:** every claim can link to source evidence IDs.
- **Safe by default:** read-only collection and explicit mutation approval.
- **Deterministic:** JSON and Markdown reports do not depend on an AI provider.
- **Auditable:** evidence fingerprints, redaction, and incident audit trail.

## Reversible Kubernetes demo

Run the local kind demo and test the full propose, live approval, TTL sweep, rollback,
verification, and human keep workflow:

```bash
docs/REVERSIBLE_DEMO.md
```

See [docs/REVERSIBLE_DEMO.md](docs/REVERSIBLE_DEMO.md).

## Validation thesis

Before expanding features, OpsPilot is testing one hypothesis:

> Infra teams will try an approval-gated undo mechanism when an automated change can
> hurt production, but need confidence that the rollback restores the previous state.

The current prototype supports scale-to-zero and namespace deny-all NetworkPolicy
containment. Live scale-to-zero rollback uses rollout verification, and expiry or manual
rollback can mark the recovery as complete or rollback_failed. A human keep endpoint
removes the expiry deadline; automated keep/extend renewal is not implemented.

## 60-second architecture

```text
Existing MCP tools / scanners / cloud CLIs
                 |
                 v
        OpsPilot evidence ledger
                 |
  normalize -> deduplicate -> redact -> correlate
                 |
       claims -> owners -> actions -> report
```

## Evidence producer support

OpsPilot is designed to consume evidence from established open-source scanners:

- **Syft** - generates SPDX or CycloneDX SBOMs
- **Grype** - scans images, filesystems, and SBOMs for CVEs
- **Trivy** - scans containers, filesystems, repositories, secrets, and IaC
- **OSV-Scanner** - correlates dependencies against Google's OSV database
- **testssl.sh** - inventories live TLS and post-quantum key-exchange support
- **Dependency-Track** - optionally aggregates CycloneDX/SBOM findings continuously
- **IBM CBOM/CycloneDX extensions** - captures cryptographic assets for migration analysis

Use them as evidence producers. OpsPilot performs normalization, blast-radius
correlation, claim tracking, remediation ownership, redaction, and audit reporting.

```bash
python scripts/ingest_security_evidence.py \
  --asset-id checkout-api \
  --sbom opspilot-sbom.cyclonedx.json \
  --findings trivy-results.json \
  --tls-host https://checkout.example.invalid
```

## MCP workflow

OpsPilot exposes incident, evidence, security, cryptographic-readiness, and
organization-wiring tools through MCP.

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

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

opspilot serve
```

In another terminal:

```bash
opspilot-mcp
opspilot create "Checkout latency spike" --severity high
opspilot list
```

API documentation: http://127.0.0.1:8000/docs

## Vulnerable sandbox

A deliberately weak target is available in `examples/vulnerable-app`. It contains
old Python dependencies and an RSA-1024 demo key generation step. Use it only in
an isolated container for demonstration and scanner testing.

```bash
docker build -t opspilot-vulnerable-demo examples/vulnerable-app
pqcheck opspilot-vulnerable-demo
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
| GET | `/health` | Health check |
| GET / POST | `/incidents` | List / create incidents |
| POST | `/incidents/{id}/events` | Add evidence |
| GET | `/incidents/{id}/evidence` | List deduplicated evidence |
| GET | `/incidents/{id}/audit` | Read audit trail |
| POST | `/security/assets` | Record an asset |
| POST | `/security/vulnerabilities` | Record a CVE finding |
| POST | `/security/sbom` | Record an SBOM |
| POST | `/security/cryptography` | Record cryptographic readiness |
| GET | `/security/summary` | Prioritized security summary |
| GET | `/incidents/{id}/report` | JSON report |
| GET | `/incidents/{id}/report.md` | Markdown report |
| POST | `/containment/propose` | Propose an evidence-linked Kubernetes containment action |
| GET | `/containment/{id}` | Inspect containment status |
| POST | `/containment/{id}/approve` | Human-approved dry-run or live execution |
| POST | `/containment/{id}/rollback` | Roll back executed containment |
| POST | `/containment/sweep-expired` | Automatically roll back TTL-expired executed containment |

## Web UI key warning

A `VITE_OPSPILOT_API_KEY` value is compiled into browser JavaScript and can be read by
anyone who loads the page. It is suitable only for local or trusted-network use. Do not
place `OPSPILOT_APPROVER_KEY` in the web app or `VITE_*` configuration. For shared
deployments, add a server-side login/proxy that attaches the agent key after authentication.

> OpsPilot's strongest current niche is approval-gated infrastructure containment,
> not replacing HolmesGPT or production CVE/SBOM scanners. It is an evidence-first
> working prototype and a candidate portfolio project until engineers validate demand.

## API-key behavior

By default, `OPSPILOT_API_KEY` is unset and the API is reachable from its listener
address without authentication. Incident, report, security, and containment
operations become authenticated when `OPSPILOT_API_KEY` is set. The signed webhook
endpoint remains protected by `OPSPILOT_WEBHOOK_SECRET` independently.

`OPSPILOT_APPROVER_KEY` is required for containment approval, rollback, and expiry
and must differ from `OPSPILOT_API_KEY`. Run the API behind a private network or
reverse proxy before exposing these operations.

## Docker

```bash
docker compose up --build
```

The API is on port 8000 and persists SQLite data in a named volume.

The `OPSPILOT_APPROVER_KEY` must differ from `OPSPILOT_API_KEY`. Containment
approval, rollback, and automatic expiry require `X-Approver-Key` in addition
to `X-API-Key`. The MCP proposal tool cannot approve or execute containment.

## Safety

- Evidence collection is read-only by default.
- Mutations require explicit approval.
- Secrets are redacted before persistence.
- Raw claims remain separate from observed evidence.
- Correlation is not proof of causation or exploitability.
- SQLite is designed for local evaluation, not multi-tenant production use.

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
- Multi-tenancy and role-based access
- Long-term evidence retention

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
and [SECURITY.md](SECURITY.md). Use synthetic operational data in examples.

## License

Apache-2.0. See [LICENSE](LICENSE).
