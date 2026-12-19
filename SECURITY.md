# Security Policy

OpsPilot is an early-stage project. Do not use it as the sole system of record for
production incident or vulnerability response.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Use GitHub private
vulnerability reporting when enabled, or contact the repository owner through the
verified maintainer contact on GitHub.

## Reporting scope

Report vulnerabilities affecting:

- API authentication or authorization
- HMAC webhook verification
- Secret redaction or audit-log persistence
- Evidence deduplication and provenance
- MCP mutation approval enforcement
- Local CLI adapter command execution
- SBOM, CVE, or cryptographic inventory handling
- Container images and supply-chain artifacts

## Security capabilities

OpsPilot supports:

- Optional API key authentication
- HMAC SHA-256 signed webhook ingestion
- Secret redaction before evidence and audit persistence
- Read-only fallback adapters by default
- Explicit approval gates for mutations
- Evidence and audit trails
- SBOM and vulnerability findings from existing scanners
- Cryptographic asset and post-quantum migration inventory

OpsPilot does not perform cryptographic operations or replace SBOM, CVE, container,
SIEM, IAM, or cloud security tools. It coordinates their evidence.

## Data handling

- Treat incident payloads, logs, traces, SBOMs, and scanner findings as sensitive.
- Never persist private keys or secret material.
- Do not send customer data or credentials to optional AI providers.
- Restrict API access to trusted networks or authenticated deployments.
- Back up and protect the SQLite database.
- Define retention and access controls before production use.
- Review evidence redaction for organization-specific secret formats.

## Supply-chain checks

Pull requests and scheduled builds run:

- Python dependency auditing
- Container image building
- SBOM generation
- Container vulnerability scanning
- SARIF upload to GitHub code scanning

Scans provide evidence and do not guarantee that a build is risk-free.

## Post-quantum readiness

OpsPilot records cryptographic inventory and migration status. It does not claim
that an organization is quantum-safe based on inventory data alone. Readiness requires
verified crypto-agility, vendor support, protocol migration, key and certificate
rotation, and operational validation.

## Reversible-action safety boundary

The experimental live adapter is limited to Deployment replica changes, requires
explicit enablement and a context/namespace allowlist, and uses an exact-plan
approval digest and separate human key. Keep the service private and isolate its
Kubernetes credentials. Do not treat a replica count restoration as application
recovery. Expiry depends on the worker and target availability; review retry and
manual-attention states. Shared keys do not establish individual identity, and
SQLite audit entries are not tamper-resistant. See the
[operator guide](docs/REVERSIBLE_ACTIONS.md). Redaction is heuristic: never submit
secrets, even in fields expected to be redacted.
