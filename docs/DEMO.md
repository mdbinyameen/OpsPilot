# Demonstrations

## Reversible actions (recommended)
Run `opspilot demo` after installing the package. It uses an isolated temporary database, requires no network or Kubernetes, and walks through a human-approved simulated scale change followed by expiry-driven restoration using an accelerated demo clock.

To see real wall-clock expiry, start the local API and dashboard with distinct keys as described in the [README](../README.md). Create a demo proposal, approve it and wait one minute. Inspect the resulting audit and replica state.

## Security evidence
`python scripts/demo_security.py` records synthetic incident, CVE and cryptographic inventory findings against a running local API. It does not contact a real vulnerability database. See [evidence guide](EVIDENCE.md).
