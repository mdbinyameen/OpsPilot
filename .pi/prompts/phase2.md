---
description: Phase 2 - Add post-rollback health verification & YAML policy engine
---
Read `docs/IMPLEMENTATION_STATUS.md` and the containment/security modules in `src/opspilot/`.

Implement Phase 2 governance & recovery:
1. Add post-rollback Kubernetes health verification (do not mark `ROLLED_BACK` without verifying workload readiness or recording explicit verification failure).
2. Add stale-plan precondition checks before execution and rollback.
3. Implement a lightweight YAML policy engine with example policies in `examples/policies/` (production approval rules, restricted namespaces, blast-radius thresholds).
4. Add tests in `tests/` for rollback verification failure, stale preconditions, and policy evaluation, then run `pytest` and `ruff check .`.

Update `docs/IMPLEMENTATION_STATUS.md` and stop for my review.
