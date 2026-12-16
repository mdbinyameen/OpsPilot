# LinkedIn launch post

I built OpsPilot and pqcheck to test one narrow question: can an AI coding agent
propose an infrastructure change, expose the undo plan, and wait for a human
with separate approval credentials before execution?

pqcheck is a zero-config Go CLI for repository directories and HTTPS endpoints.
OpsPilot records the evidence, proposal, approver, execution, rollback, and
expiry state. A test cluster can use scale-to-zero and a Kubernetes NetworkPolicy
quarantine flow.

This is not a replacement for incident tooling or vulnerability scanners. It is
an experiment in reversible, approval-gated infrastructure changes.

Repository: https://github.com/mdbinyameen/OpsPilot
Release: https://github.com/mdbinyameen/OpsPilot/releases/tag/v0.1.0
