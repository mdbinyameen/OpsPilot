---
description: Phase 1 - Enforce action state machine, idempotency, and dry-run isolation
---
Read `docs/PRODUCT_AUDIT.md` and the containment/models/store modules in `src/opspilot/`.

Implement Phase 1 stabilization:
1. Enforce strict state transitions (`PROPOSED -> VALIDATING -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> VERIFYING -> SUCCEEDED`, plus `REJECTED`, `EXPIRED`, `CANCELLED`, `FAILED`, `ROLLBACK_PENDING`, `ROLLED_BACK`, `ROLLBACK_FAILED`).
2. Add idempotency keys and prevent duplicate execution or concurrent approval corruption.
3. Ensure dry-runs are strictly isolated and never recorded as live executions.
4. Add unit & API tests in `tests/` covering invalid transitions, duplicate execution, and dry-run isolation, then run `pytest` and `ruff check .`.

Update `docs/IMPLEMENTATION_STATUS.md` and stop for my review.
