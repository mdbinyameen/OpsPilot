# Roadmap

## v0.2 reversible-action foundation (review candidate)
- [x] Offline, persistent demonstration (no Kubernetes or AI)
- [x] Exact plan digest and separate approval credential
- [x] Typed Deployment replica changes, explicit context and namespace allowlist
- [x] Durable execution and rollback intent, expiry worker, restart recovery
- [x] Keep, extend, reject, manual rollback and bounded retry
- [x] UID, resourceVersion, ownership and configuration drift guards
- [x] Desired-state and replica readiness inspection, audit history
- [x] CLI, dashboard, REST and MCP proposal flow
- [x] Local automated tests and disposable-kind integration test workflow
- [ ] Confirm actual CI and kind results before release

## Next — driven by test users
- [x] OIDC / SSO, individual operator identity and roles (v0.3)
- [x] Namespace, size and approver policies (v0.3)
- [ ] Emergency stop for all live changes
- [ ] Docker on a single server, for small teams without Kubernetes
- [ ] Alerts that open incidents automatically
- [x] Multi-instance workers, PostgreSQL and metrics (v0.3)
- [ ] Tamper-evident audit export and retention
- [ ] Kubernetes deployment/image rollback with rollout-specific safety tests
- [ ] Additional typed adapters for cloud resources and deployment systems
- [ ] Terraform-specific compatibility research: not every plan is reversible
- [ ] End-to-end service-health verification and integration with existing monitoring

Validate the core with five infrastructure engineers and at least two disposable-cluster trials before broadening live mutation capabilities. Keep incident investigation, CVE and PQC tools as supporting integrations rather than competing product directions.
