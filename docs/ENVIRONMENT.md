# Environment discovery and monitoring

OpsPilot can build an inventory from existing MCP connections, a Git checkout and authorized
CLI sessions. Discovery is read-only.

## Generate your first dashboard

Install from this checkout with Python 3.10 or newer. Run discovery from a
trusted project directory with trusted MCP settings. No cloud CLI is required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
opspilot init --only mcp
```

Open the printed file URL. The interactive report works offline without a web
server, Node.js or an incident. Search records, select a resource type or inspect
coverage by source. Missing tools, failed reads and incomplete reads are reported
separately. A successful read can legitimately return zero records.

### Use existing MCP connections

In an agent with the OpsPilot skill, ask **“Discover my connected infrastructure
tools and populate the OpsPilot dashboard.”** The host can use signed-in tools
without handing their credentials to OpsPilot. The skill calls
`sync_mcp_inventory` with a complete batch of inventory labels. Each sync replaces
the previous host batch. For a host without OpsPilot registered, the skill can
pipe the same JSON array to `opspilot sync-mcp` through stdin.

On first local launch with no snapshot, `opspilot serve` discovers MCP sources.
Use `--no-discover-mcp` to skip that step and the default local monitor.

| Connection | How discovery works |
|---|---|
| User-level Streamable HTTP | Reads enabled entries from supported Codex, Claude, Cursor and VS Code config files. Uses HTTPS or loopback HTTP with configured headers or bearer-token environment references. |
| Host-managed connections | The host reads authorized inventory. OpsPilot stores the labels, source tool and observation time. Saved results keep that time across direct refreshes. |
| User-level stdio | Listed automatically. To start a trusted local command explicitly, use `opspilot init --only mcp --stdio NAME`. Repeat the flag for multiple servers. |
| Project entries and legacy SSE | Listed only. Use the connected host to read inventory. OpsPilot does not execute commands from project files. |

Direct reads list MCP resource names without fetching their contents. OpsPilot
also calls supported inventory tools such as `list_repositories`, `list_services`
and `list_dashboards` only when marked read-only and callable without arguments.
See [supported readers](../src/opspilot/mcp_inventory.py). Tool annotations come
from the server, so connect only to trusted services. The first page is read
with a 500-record cap per direct server. Additional pages and unsupported
arguments are flagged. OAuth sessions held by another host are not imported.
Use the same working directory or absolute `OPSPILOT_DB` across clients.

### Continuous monitoring and dependency analysis

```bash
opspilot serve --port 8001 --monitor-seconds 60
```

The loopback CLI starts a read-only monitor by default. Each cycle checks
supported direct HTTP servers and rereads configuration, then waits 60 seconds.
The monitor runs while the API is running, even with no browser open. The
Environment view refreshes from the API every ten seconds. Offline HTML is
a point-in-time report. The last 120 MCP check summaries stay in SQLite and
the dashboard shows up to 24. Keep one monitoring process per database.

- Set `--monitor-seconds 0` to disable polling. The minimum positive delay is
  five seconds. For standalone Uvicorn or container deployments, explicitly
  set `OPSPILOT_MONITOR_SECONDS` and make trusted server settings available.
- To repeatedly start a trusted user-level stdio command, add
  `--monitor-stdio NAME` for each selected server. The command runs each cycle.
  Project commands and other listed-only connections stay inactive.
- Connections managed by the AI host require another `sync_mcp_inventory` batch
  to refresh. Their timestamps do not advance during direct checks. After 15
  minutes OpsPilot flags overdue reports and excludes stale health from impact
  analysis. Vendor CLI inventories are not continuously rerun.
- Sources can supply `list_services` records with `depends_on`, `dependencies` or
  `dependsOn`, or `list_service_edges` and `list_service_dependencies` pairs
  using caller/callee, source/target or parent/child. The same read-only tool
  restrictions apply. Git inventory also reads Compose `depends_on` declarations.
- Host inventory supports service `health` and a `depends_on` array of names.
  Give related records the same server and scope. Service names match exactly.
  A chain of callers indicates potential impact. Only explicit links are used.

Risks include failed or partial inventory reads, stale reports, active alerts,
unhealthy services, replica shortfalls, unverified dependencies and a detected
cycle per scope. A missing service can mean limited visibility. The monitor
does not remediate issues or establish root cause.

### Optional local CLI inventory

Run `opspilot init` to combine MCP with the following CLI sources.

| Source | Default scope |
|---|---|
| Git | Current checkout, tracked manifests, GitHub workflows and root Compose service declarations |
| GitHub CLI | Signed-in account's repositories. Use `--github-org NAME` for a specific organization. |
| Docker | Container names and states in the active context |
| kubectl | Selected context and deployments across namespaces, subject to list access |
| AWS CLI | EC2 instances in the active account and region |
| Azure CLI | Resources in the active subscription |
| Google Cloud CLI | Compute instances in the active project |

```bash
opspilot init --only git
opspilot init --only gh --github-org YOUR_ORG
opspilot init --only docker --only kubectl
```

Additional source keys are `aws`, `az` and `gcloud`. Each run replaces the last
snapshot, including restricted runs. The limit is 500 displayed records per CLI
and 15 seconds per command. Use the same working directory or absolute
`OPSPILOT_DB` path for the CLI, API and MCP. The default files are `opspilot.db`
and `opspilot-environment.html`. Keep both private because they contain resource
names. Run discovery again and reload to refresh. The browser does not run commands.

The MCP tool `discover_environment` accepts `only=["mcp"]` for direct discovery.
The host bridge projects only resource labels. Never put credentials or sensitive
content into inventory fields.
