# Launch assets

## Hacker News: Show HN

**Title:** Show HN: pqcheck and OpsPilot - PQC/SBOM evidence with an approval-gated Kubernetes kill switch

**First comment:**

I built pqcheck and OpsPilot to solve two problems that show up during security incidents:

1. Post-quantum and dependency evidence is spread across SBOMs, scanners, TLS checks, and cloud tools.
2. AI agents are useful for correlation, but production containment should require explicit human approval.

`pqcheck` is a Go CLI and GitHub Action for directory, URL, and eventually container targets. It produces a terminal, JSON, or Markdown scorecard. OpsPilot is a vendor-neutral MCP evidence ledger that normalizes findings, separates claims from evidence, and records audit history.

The Kubernetes containment module is intentionally narrow: AI agents can propose namespace quarantine or deployment scale-to-zero. Human CLI approval is required for execution. Live scale-to-zero preserves the observed replica count for rollback. Protected namespaces are blocked.

The repository includes a deliberately weak sandbox for reproducible testing:

```bash
docker build -t opspilot-vulnerable-demo examples/vulnerable-app
pqcheck ./examples/vulnerable-app
```

I would especially value feedback on the cryptographic detection rules, false-positive risk, containment guardrails, and the MCP boundary.

## Reddit

**Title:** I built an open-source PQC/SBOM scanner and MCP evidence ledger with human-approved Kubernetes containment

**Body:**

NIST PQC timelines and EU/NIST supply-chain requirements are making it difficult to answer a basic question during an incident: what is deployed, what is vulnerable or quantum-weak, and what evidence supports that conclusion?

I built OpsPilot and pqcheck to keep that workflow lightweight:

- `pqcheck` provides a local scorecard for repository directories and HTTPS endpoints.
- OpsPilot accepts evidence through MCP, API, or CLI and links findings to incidents and claims.
- Kubernetes containment proposals require human approval and include rollback behavior.
- The repository includes an isolated vulnerable sandbox for testing.

Example:

```bash
docker build -t opspilot-vulnerable-demo examples/vulnerable-app
pqcheck ./examples/vulnerable-app
pqcheck ./examples/vulnerable-app --push http://127.0.0.1:8000 --asset-id vulnerable-demo
```

Please review the public repository and challenge the containment guardrails or scanner design. The project is Apache-2.0 and does not claim that a scan proves PQC readiness or exploitability.

## Release checklist

- Merge `develop` into `main` only after validation.
- Tag `v0.1.0` and verify GitHub Actions creates cross-platform `pqcheck` binaries.
- Add GitHub topics: `post-quantum`, `pqc`, `sbom`, `cbom`, `mcp`, `devsecops`, `incident-response`, `kubernetes`, `cve`.
- Generate `docs/demo.gif` with `vhs demo.tape` and embed it in the README.
- Upload a 1280x640 social preview in repository Settings.
- Submit focused PRs to MCP, CBOM, and DevSecOps curated lists.
