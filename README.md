# OpsPilot

**Open-source incident intelligence for infrastructure teams.**

OpsPilot helps teams capture operational signals, connect events to services and
deployments, and produce a transparent incident timeline and Markdown report.
The core works without an AI provider.

[![CI](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mdbinyameen/opspilot/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Status: early MVP / alpha.** The API currently has no authentication. Run it
> only on localhost or a trusted network. Do not use this version as the sole
> production incident system.

## Why OpsPilot?
Incident response often scatters evidence across alerts, logs, deployments and
chat threads. OpsPilot provides a small, self-hostable place to assemble that
evidence without locking core workflows to a particular AI vendor.

## Features
- Incident lifecycle: open, investigating, monitoring, resolved.
- Event ingestion with source, service, severity, timestamp and deployment ID.
- Ordered incident timeline and service activity summary.
- Deterministic JSON and Markdown investigation reports.
- Python CLI and a starter React/TypeScript web interface.
- Docker Compose, automated tests and GitHub Actions CI.
- Optional AI is intentionally not required for core workflows.

## Quick start

### 1. Install
Python 3.10+ is required.

```bash
git clone https://github.com/mdbinyameen/opspilot.git
cd opspilot
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Start the API
```bash
opspilot serve
```
API docs: http://127.0.0.1:8000/docs

### 3. Create an incident and add events
In another terminal:
```bash
opspilot create "Checkout latency spike" --severity high
opspilot list
opspilot event INCIDENT_ID checkout "p99 latency exceeded 2s" \
  --source prometheus --severity error --kind alert \
  --deployment-id deploy-123
opspilot report INCIDENT_ID --output report.md
```
Replace `INCIDENT_ID` with the ID returned by the create command.

### 4. Run the web UI
```bash
cd web
npm install
npm run dev
```
Open the Vite URL shown in the terminal. Set `VITE_OPSPILOT_API` if the API
runs somewhere other than `http://127.0.0.1:8000`.

### Docker
```bash
docker compose up --build
```
The API is available on port 8000 and persists SQLite data in a named volume.

## API overview
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET / POST | `/incidents` | List / create |
| GET / PATCH / DELETE | `/incidents/{id}` | Read / update / delete |
| POST | `/incidents/{id}/events` | Add an event |
| GET | `/incidents/{id}/report` | Structured report |
| GET | `/incidents/{id}/report.md` | Markdown report |

## Example event
```json
{
  "source": "deployment-webhook",
  "service": "checkout",
  "kind": "deployment",
  "message": "Version 2.8.1 deployed",
  "severity": "info",
  "deployment_id": "deploy-123"
}
```

## AI policy and future integration
OpsPilot's initial investigation engine is deterministic. Future AI adapters must:
- Be opt-in and disabled by default.
- Clearly separate source facts from generated hypotheses.
- Never claim correlation proves causation.
- Support redaction and explicit operator approval.
- Avoid sending secrets or sensitive customer data to third parties.

## Roadmap
See [ROADMAP.md](ROADMAP.md). Feature requests and bug reports are welcome.

## Contributing
Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
and [SECURITY.md](SECURITY.md). Please use synthetic data in examples and issues.

## Maintainer
Created and maintained by [@mdbinyameen](https://github.com/mdbinyameen).
The project is community-driven; contributions are welcome.

## Licence
Apache-2.0. See [LICENSE](LICENSE).
