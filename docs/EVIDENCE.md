# Evidence and scanner workflows

OpsPilot's incident and security ledger complements established tools. It imports and records evidence; it is not a substitute for a vulnerability scanner or investigative agent.

## Incidents
```bash
opspilot serve
opspilot create "Checkout latency spike" --severity high
opspilot list
opspilot event INCIDENT_ID checkout "p99 latency exceeded threshold" --source prometheus --severity error --kind alert
opspilot report INCIDENT_ID --output incident-report.md
```
If the API is authenticated, configure the same `OPSPILOT_API_KEY` in the CLI environment. The API has signed webhook ingestion using `OPSPILOT_WEBHOOK_SECRET`.

## Security evidence
Use Syft, Grype, Trivy, OSV-Scanner, Dependency-Track and TLS/CBOM scanners as evidence producers. OpsPilot stores assets, deployed versions, SBOMs, known vulnerabilities, cryptographic inventory, claims and audit history.
```bash
python scripts/demo_security.py
python scripts/ingest_security_evidence.py --asset-id checkout-api --sbom opspilot-sbom.cyclonedx.json --findings trivy-results.json
```

## Standalone pqcheck
Build the separate Go tool from the module directory:
```bash
cd pqcheck
go build -o pqcheck .
./pqcheck ../examples/vulnerable-app
./pqcheck https://example.com
```
See `.github/workflows/pqcheck-demo.yml` for CI usage. A scorecard reports detectable signals, not proof of cryptographic readiness or exploitability.

The vulnerable sandbox intentionally contains weak dependencies. Never deploy it outside an isolated lab.

## Agent evidence tooling
The MCP server includes organization profile discovery, evidence source queries, incident and security records, reports and audit resources. Operator-configured adapter examples live in `opspilot.adapters.example.json`. Only configure trusted read-only adapters. Existing agents can continue using their established tools.
