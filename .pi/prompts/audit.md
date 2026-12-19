---
description: Phase 0 - Audit OpsPilot repo and write docs/PRODUCT_AUDIT.md
---
Inspect the OpsPilot codebase (`src/opspilot/`, `pqcheck/`, `tests/`, `web/`, `README.md`, `ROADMAP.md`, `SECURITY.md`).

Create `docs/PRODUCT_AUDIT.md` covering:
1. Current architecture & implemented vs. documented features
2. Top 5 critical bugs, security vulnerabilities, or unsafe defaults (focus on dry-run vs. live execution, rollback verification, state transitions, and API auth defaults)
3. Test coverage gaps
4. Prioritized remediation plan

Stop immediately after writing `docs/PRODUCT_AUDIT.md` and summarize the top 5 findings for my approval.
