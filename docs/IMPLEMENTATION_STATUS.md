# Phases 5 to 8 — Installation, identity, policies and scale

## Files changed

- **Installation:** `Dockerfile` (dashboard, kubectl, non-root), `charts/opspilot`, `.github/workflows/release.yml` and `ci.yml`, `src/opspilot/demo.py` (moved from `scripts/`), `pyproject.toml` 0.2.0.
- **Identity:** `src/opspilot/auth.py`, `web/src/SignIn.tsx` and approval controls in `Inventory.tsx`. MCP audit and security reads now go through the API instead of a local database file.
- **Policies:** `src/opspilot/policy.py` rewritten and enforced at proposal and approval.
- **Scale:** `src/opspilot/db.py` (SQLite and PostgreSQL), `slack.py`, `/metrics`, `/ready`, `opspilot backup`. Incident edits are now transactional.

## Verification

- 79 pytest tests passed on Python 3.15. Before the last fix and its test, 78 passed on 3.10 and 3.12. The control-plane and identity suites also passed on PostgreSQL 17. Ruff and the web build passed.
- In a disposable kind cluster, rendered chart manifests ran two replicas on PostgreSQL with the chart's own RBAC. Chromium signed in, approved a live action and signed out. Policies and RBAC blocked out-of-scope targets. The worker restored 3 of 3 replicas.
- That run found two defects, both fixed: a crash on Python before 3.14, and a false `rollback_failed` when two replicas raced.
- Single sign-on was tested against a local provider with real signatures.

## Not verified

- No real identity provider, Slack workspace, ingress or cloud cluster. No NetworkPolicy traffic enforcement.
- `helm install` itself was not run. The chart was linted, rendered and applied with kubectl.
- The release workflow has never run. PyPI needs a trusted publisher and an available package name.

## Upgrade notes

- Change ownership of existing container volumes once. See Docker in the README.
- `PolicyEngine` is replaced by `load_policies` and `violations`. `scripts/demo_security.py` is now `opspilot-demo`.

---

# Phase 4 — Reliable containment and safe defaults

## Files changed

- `src/opspilot/containment.py` validates targets, pins the kubectl context, verifies execution and rollback against the cluster, and adds atomic status changes. It replaces three checks that always returned true.
- `src/opspilot/api.py` runs a rollback worker, retries failed rollbacks, audits containment, adds rejection and narrows the default browser origins.
- `src/opspilot/cli.py` shows the target, cluster and mode before approval, adds `contain-reject` and refuses a public listener without an API key.
- `Dockerfile` and `docker-compose.yml` fail to start without keys.
- `tests/test_control_plane.py`, `tests/test_api.py`, README and `.env.example` cover the new behavior.

## Verification

- 55 pytest tests passed with one upstream Starlette HTTPX deprecation warning. Ruff passed.
- A disposable kind cluster (Kubernetes 1.37) ran the real API and kubectl. The worker restored 3 of 3 replicas after the deadline while the kubeconfig pointed elsewhere. Quarantine was created and removed. An outside replica change was left alone. Two concurrent approvals returned 200 and 409. A flag-shaped target was rejected.
- The deadline was moved in the database to avoid waiting for the five-minute minimum TTL.
- The built image refused to start without a key and returned 401 to an unauthenticated request with one. Compose refused missing keys.

## Upgrade notes

- Compose and container deployments must set keys. Dashboards on other origins must be listed in `OPSPILOT_CORS_ORIGINS`.
- A failed rollback now has status `rollback_failed` instead of `failed`.

## Limitations and readiness

Ready for a pilot on a test cluster. NetworkPolicy traffic enforcement was not tested. Approver names are self-reported behind one shared key. The policy engine is still not connected to approval, and its blast-radius rule always fails because its resource lookup does not exist. The image has no kubectl or dashboard, and runs as root. SQLite supports one API process.

---

# Phase 3 — Continuous monitoring, service links and risk detection

## Files changed

- `src/opspilot/monitor.py`, `api.py` and `cli.py` run non-overlapping checks with the API lifecycle, retain bounded SQLite history and publish status through the existing authenticated environment route.
- `mcp_inventory.py`, `mcp_server.py`, `environment.py` and the OpsPilot skill copies support service links, health observations, alert states and Compose declarations.
- `environment.js` and `web/src/Environment.tsx` show recent checks, scoped dependencies, risks and possible upstream impact. The CLI report is static.
- `tests/test_monitor.py` and the README cover operator behavior and limits.

## Verification

- 40 pytest tests passed with one upstream Starlette HTTPX deprecation warning. Ruff and the production web build passed.
- A real local MCP server returned files, became unreachable through a reserved port, and recovered. The active warning cleared and history retained the failed check.
- Chromium verified the live dashboard at desktop and mobile widths and dependency filtering and impact presentation in an isolated test report. Test records were not added to the operator database.
- The local API on port 8001 completed repeated checks. Its current inventory has one host-managed GitHub report, a listed Node tool, zero directly pollable MCP servers and no service-map evidence.

## Limitations and readiness

Ready for integration testing with a service catalog or tracing MCP server. Continuous direct monitoring requires a running API and a supported, authorized endpoint. Host-only reports need another agent sync. The monitor does not sample private host sessions, reconstruct unknown topology, or execute remediation.

---

# Phase 2 — MCP inventory and host synchronization

## Files changed

- `src/opspilot/mcp_inventory.py`, `environment.py`, `mcp_server.py`, `cli.py` and `pyproject.toml` add configuration discovery, scoped MCP reads, first-run inventory and host batch persistence.
- `src/opspilot/environment.js` and `web/src/Environment.tsx` show observation times and refresh the open view after a sync.
- The Codex, Claude and GitHub skill copies, README and `tests/test_mcp_inventory.py` describe and exercise the workflow.

## Verification

- 36 pytest tests passed, with one Starlette HTTPX deprecation warning. Ruff and the production web build passed.
- A clean wheel installation generated an offline report without vendor CLIs. Local Streamable HTTP and stdio servers listed real files. Tests checked untrusted configuration isolation, tool filtering and saved observation times.
- Codex listed one repository through the connected GitHub account. The OpsPilot stdio tool saved that result with an empty PATH. The local Node tool was listed only.
- Verified first local API launch, online and offline rendering, search, mobile width and automatic display refresh with Chromium.

## Limits and readiness

Ready for a scoped MCP pilot. Host-managed OAuth requires host participation on each refresh. Direct reads cover a limited set of annotated list tools and first-page metadata. Stdio commands require explicit selection or an existing host session. No organization-wide cloud, Kubernetes or observability deployment was available for validation. No infrastructure changes were made.

---

# Phase 1 — Environment discovery and automatic dashboard

## Files changed

- `src/opspilot/environment.py` and `environment.js` collect scoped records, persist the latest snapshot in SQLite and generate a private offline dashboard.
- `cli.py`, `mcp_server.py`, `api.py` and the three OpsPilot skill copies expose CLI and MCP discovery and read-only snapshot retrieval.
- `web/src/App.tsx`, `web/src/Environment.tsx` and Vite configuration add the same inventory as the default view.
- `pyproject.toml`, `.gitignore`, `tests/test_environment.py` and the README cover installation, output hygiene, verification and scope.

## Tests and observations

- 32 pytest tests passed. One Starlette HTTPX deprecation warning remains. Ruff, the production web build and diff whitespace checks passed.
- Built a wheel, installed it in a fresh virtual environment and generated a Git-only report. A stdio MCP client listed and invoked the tool successfully.
- Chromium verified offline and React reports with search, source selection and mobile width. React navigation to incidents worked.
- Live discovery returned 12 workspace entries and one account repository. Docker was unreachable, kubectl had no selected context and the cloud CLIs were unavailable. No infrastructure changes were made.

## Limits and readiness

Ready for a scoped pilot. Successful Docker, Kubernetes, cloud and GitHub organization reads still need authorized integration testing. Discovery uses the current CLI contexts, replaces the latest snapshot and requires an explicit rerun. Declared services do not establish runtime health. No background collection, service topology inference or automatic remediation is included.

---

# Dashboard and workflow review

## Files changed

- `web/src/` and npm manifests implement a responsive incident queue, investigation forms, API health and errors, inventory and read-only containment.
- `src/opspilot/` fixes model and policy syntax, persists nested updates, records edit audits, redacts new event messages, includes owner and actions in reports, lists containment records and handles command startup failures.
- `scripts/ingest_security_evidence.py` accepts CycloneDX components and API authentication, associates components with assets and avoids inferring exploitation from vendor IDs.
- `tests/` replaces placeholder containment checks and covers persistence, reports, ingestion, redaction and failure handling.
- `README.md`, `dashboard.png` and `investigation.png` document local operation with sample data.

## Verification

- `pytest` passed 29 tests. Starlette emitted one deprecation warning about its HTTPX test client.
- `ruff check .` passed. The TypeScript and Vite production build passed.
- Headless Chromium at 1280 and 375 pixels used a temporary SQLite database and local API. The smoke run covered creation, assignment, evidence, linked hypotheses, actions, audit, both report downloads, demo CVE correlation, CycloneDX import, empty containment, resolution and filtering.
- No live Kubernetes, cloud or external scanner execution was performed.

## Known limitations

This local prototype uses manual refresh and page-scoped incident filters. Concurrent edits can overwrite lists of actions or hypotheses. Imported findings depend on supplied IDs and data quality. Previous records are not reclassified or scrubbed. Approval and rollback remain outside the dashboard. TTL expiry requires calling the sweep. Rollback does not verify recovery. The standalone policy evaluator lacks a resource inventory for blast-radius checks and is not a deployment gate.

## Ready for next phase

Ready for local operator review. Live infrastructure validation remains outstanding.

## Incident follow-up queue

- Store, API and CLI provide a read-only cross-incident queue with filtered totals.
- tests/test_follow_ups.py covers shift handoff and access controls.
- Each request scans stored incident JSON and sorts matching actions in memory.
  Benchmark with representative data before deploying at scale.
