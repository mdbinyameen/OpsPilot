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

## Reversible actions

- `opspilot demo` — isolated offline simulation.
- `opspilot contain-propose INCIDENT ASSET TARGET EVIDENCE_ID JUSTIFICATION --execute` — prepare a mutable demo plan; defaults to preview-only without the flag.
- `opspilot contain-list` — list actions.
- `opspilot contain-status ACTION_ID` — inspect exact plan and outcome.
- `opspilot contain-approve ACTION_ID OPERATOR` — display and approve the exact plan with the separate human key.
- `opspilot contain-reject ACTION_ID OPERATOR` — reject a pending plan.
- `opspilot contain-rollback ACTION_ID OPERATOR` — request recovery.
- `opspilot contain-extend ACTION_ID OPERATOR MINUTES` — extend an active lease (max 24 hours total).
- `opspilot contain-keep ACTION_ID OPERATOR` — cancel expiry and retain the change.
- `opspilot contain-audit ACTION_ID` — inspect the action state transition history.

Set the agent API key in the environment; the CLI prompts separately for the human key. Read [the operator guide](REVERSIBLE_ACTIONS.md) before enabling live mode.
