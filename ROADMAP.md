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
- [ ] OIDC / SSO, individual operator identity and scoped RBAC
- [ ] Policy profiles, environment-specific limits and emergency controls
- [ ] Durable multi-instance workers, PostgreSQL and operational alerting
- [ ] Tamper-evident audit export and retention
- [ ] Kubernetes deployment/image rollback with rollout-specific safety tests
- [ ] Additional typed adapters for cloud resources and deployment systems
- [ ] Terraform-specific compatibility research: not every plan is reversible
- [ ] End-to-end service-health verification and integration with existing monitoring

Validate the core with five infrastructure engineers and at least two disposable-cluster trials before broadening live mutation capabilities. Keep incident investigation, CVE and PQC tools as supporting integrations rather than competing product directions.
