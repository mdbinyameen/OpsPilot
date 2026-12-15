---
name: OpsPilot security and PQC readiness
description: Coordinate application risk, CVE impact, SBOM evidence, cryptographic inventory, and post-quantum migration readiness.
---

# OpsPilot security workflow

## Activation

1. Discover connected asset inventory, SBOM, vulnerability scanner, container,
   cloud, repository, certificate, KMS/HSM, SIEM, and ticketing tools.
2. Prefer organization-approved MCP tools and existing scanners.
3. Build asset and dependency evidence without replacing those tools.

## Vulnerability response

1. Record asset inventory and deployed versions.
2. Import SBOM components and scanner findings.
3. Correlate CVEs with deployed services, internet exposure, owners, and versions.
4. Mark known-exploited vulnerabilities separately.
5. Calculate risk priority while retaining raw CVSS and scanner evidence.
6. Create a panic-resistant briefing: affected services, evidence, uncertainty,
   mitigations, owners, and deadlines.
7. Record compensating controls before patching.
8. Require approval for remediation that changes infrastructure or dependencies.

## Post-quantum readiness

1. Inventory public-key cryptography by system, endpoint, certificate, key type,
   protocol, signing system, KMS/HSM, and vendor dependency.
2. Record classical algorithm and key size or absence of evidence.
3. Record data-retention and cryptographic exposure horizons.
4. Track status as unknown, inventory-needed, inventory-complete,
   migration-planned, hybrid, PQC, or not-applicable.
5. Do not report PQC readiness until inventory and vendor support are verified.
6. Prioritize long-lived confidential data, signing roots, certificates,
   inter-service trust, backups, and external integrations.

## Safety

- Evidence collection is read-only by default.
- Never infer exploitability solely from severity or temporal correlation.
- Redact credentials and private keys; never record private-key material.
- Record scanner source and external reference for every finding.
- Require explicit approval before patching or cryptographic changes.
