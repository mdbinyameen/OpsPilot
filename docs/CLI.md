# CLI quick reference

Start the API:
```bash
opspilot serve
```

Create and list incidents:
```bash
opspilot create "Checkout latency" --severity high
opspilot list
```

Attach a signal:
```bash
opspilot event INCIDENT_ID checkout "p99 latency exceeded threshold" \
  --source prometheus --severity error --kind alert \
  --deployment-id deploy-2026-04-12
```

Export an investigation:
```bash
opspilot report INCIDENT_ID --output incident-report.md
```

Set `OPSPILOT_URL` if the API is not running at `http://127.0.0.1:8000`.
