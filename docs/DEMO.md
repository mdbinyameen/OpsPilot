# 60-second security demo

This demo is synthetic and does not contact a real vulnerability database or
production system.

1. Start the API:

   ```bash
   opspilot serve
   ```

2. Run the demo:

   ```bash
   python scripts/demo_security.py
   ```

The demo creates:

- An internet-facing synthetic service
- A critical known-exploited synthetic CVE finding
- A synthetic cryptographic asset with PQC readiness status
- A synthetic incident
- A prioritized security summary

Use the output to verify the exact workflow before integrating an organization's
real SBOM, vulnerability scanner, asset inventory, and cryptographic inventory.
