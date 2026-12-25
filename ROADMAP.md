# Roadmap

This roadmap is a proposal, not a promise. Priorities should be driven by user
feedback and community issues.

## v0.1 — Local MVP
- [x] Incident CRUD API
- [x] Event ingestion and ordered timeline
- [x] Deployment references and service correlation
- [x] Deterministic Markdown report
- [x] CLI and starter web UI
- [x] Docker and CI workflows

## v0.2 — Integration foundations
- [x] Webhook ingestion with signed requests
- [x] Pluggable HTTP and local-CLI adapters for common telemetry and infrastructure sources
- [x] Pagination and filtering
- [ ] Retention policies
- [x] Optional API key authentication
- [x] Role-based access
- [ ] OpenAPI client generation

## v0.3 — Investigation workflows
- [x] Evidence provenance and external references
- [x] Claims, hypotheses, and evidence-linked conclusions
- [x] Incident ownership and action items
- [x] Alert grouping and evidence deduplication
- [ ] Service dependency graph
- [x] Export formats and Markdown report templates

## Security and cryptographic readiness
- [x] Security asset, vulnerability, SBOM, and cryptographic inventory models
- [x] Known-exploited and internet-facing prioritization
- [x] MCP security evidence workflow and skill
- [x] Dependency, SBOM, container, and code-scanning CI workflow
- [ ] Secret and private-key discovery with scoped redaction
- [ ] Certificate, KMS/HSM, and protocol crypto-agility inventory
- [ ] Runbook and ticket automation for remediation
- [ ] Evidence-backed PQC migration control reporting

## Product validation gate

Do not expand the feature set until five infrastructure engineers have answered:

1. When did an automated change last hurt production?
2. How do you stop or reverse it today?
3. Would they try this on a test cluster this week?

At least two positive trial commitments are required before adding adapters or
investigation features beyond the containment proof.

## Later
- [ ] Optional AI provider adapters with redaction and human review
- [x] Multi-user deployment and role-based access
- [x] Incident audit trail
- [x] Kubernetes deployment (Helm chart)
