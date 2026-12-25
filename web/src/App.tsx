import { Environment } from "./Environment";
import { Badge, Empty, Feedback } from "./common";
import { useEffect, useState } from "react";
import {
  Activity,
  Network,
  ShieldCheck,
  Layers,
  BookOpen,
  RefreshCw,
  Plus,
  Search,
  ArrowLeft,
  ChevronRight,
  Radio,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import { api, date, Incident, Me, message, request, useData } from "./api";
import { Investigation } from "./Investigation";
import { Inventory } from "./Inventory";
import { SignIn } from "./SignIn";

const sections = [
  "Environment",
  "Incidents",
  "Security inventory",
  "Containment",
];
const icons = [Network, Radio, Layers, ShieldCheck];
const severities = ["critical", "high", "medium", "low"];
export default function App() {
  const [page, setPage] = useState(0),
    [id, open] = useState(""),
    [revision, setRevision] = useState(0);
  const refresh = () => setRevision((n) => n + 1);
  const { data, error } = useData<{ status: string }>("/health", revision);
  // Kept across refreshes so the page is not unmounted while identity is rechecked.
  const [me, setMe] = useState<Me>();
  useEffect(() => {
    request<Me>("/auth/me")
      .then(setMe)
      .catch(() => {});
  }, [revision]);
  if (me && !me.authenticated) return <SignIn sso={me.sso} done={refresh} />;
  function go(i: number) {
    setPage(i);
    open("");
    refresh();
  }
  return (
    <div className="layout">
      <aside>
        <div className="brand">
          <Activity size={31} />
          OpsPilot
        </div>
        <nav>
          {sections.map((name, i) => {
            const Icon = icons[i];
            return (
              <button
                key={name}
                aria-current={page === i ? "page" : undefined}
                onClick={() => go(i)}
              >
                <Icon />
                {name}
              </button>
            );
          })}
        </nav>
        <a href={api + "/docs"} target="_blank" rel="noreferrer">
          <BookOpen />
          API reference
        </a>
      </aside>
      <main>
        <header>
          <div className="line">
            <span className="crumb">Workspace</span>
            <ChevronRight />
            {sections[page]}
          </div>
          <div className="line">
            <span
              title={api || location.origin}
              className={
                "health " +
                (data?.status === "ok" ? "online" : error ? "offline" : "")
              }
            >
              {data?.status === "ok"
                ? "API reachable"
                : error
                  ? "API unavailable"
                  : "Checking API"}
            </span>
            {me?.name && !me.shared && (
              <>
                <span>
                  {me.name} · {me.role}
                </span>
                <button
                  onClick={() =>
                    request("/auth/logout", undefined, "POST").finally(refresh)
                  }
                >
                  Sign out
                </button>
              </>
            )}
            <button aria-label="Refresh" title="Refresh" onClick={refresh}>
              <RefreshCw />
            </button>
          </div>
        </header>
        <article>
          {page === 0 ? (
            <Environment revision={revision} />
          ) : page !== 1 ? (
            <Inventory
              key={page}
              containment={page === 3}
              revision={revision}
              refresh={refresh}
              approver={me?.role === "approver"}
              open={(id) => {
                setPage(1);
                open(id);
              }}
            />
          ) : id ? (
            <>
              <button className="plain" onClick={() => go(1)}>
                <ArrowLeft />
                All incidents
              </button>
              <Investigation id={id} revision={revision} refresh={refresh} />
            </>
          ) : (
            <Queue revision={revision} open={open} />
          )}
        </article>
      </main>
    </div>
  );
}
function Queue({
  revision,
  open,
}: {
  revision: number;
  open: (s: string) => void;
}) {
  const [offset, setOffset] = useState(0),
    [tab, setTab] = useState("Active"),
    [query, search] = useState(""),
    [severity, filter] = useState(""),
    [creating, create] = useState(false);
  const { data, error } = useData<Incident[]>(
    "/incidents?limit=101&offset=" + offset,
    revision,
  );
  const items = data?.slice(0, 100) || [];
  const groups: Record<string, Incident[]> = {
    Active: items.filter((x) => x.status !== "resolved"),
    Resolved: items.filter((x) => x.status === "resolved"),
    All: items,
  };
  const rows = groups[tab].filter(
    (x) =>
      (!severity || severity === x.severity) &&
      [x.id, x.title, x.owner, ...x.affected_services]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  if (creating || (data?.length === 0 && !offset))
    return (
      <Create
        open={open}
        cancel={creating && data?.length ? () => create(false) : undefined}
      />
    );
  return (
    <>
      <div className="heading">
        <h1>Incidents</h1>
        <button
          className="primary"
          disabled={!data}
          onClick={() => create(true)}
        >
          <Plus />
          New incident
        </button>
      </div>
      {!data ? (
        <Feedback error={error} />
      ) : (
        <>
          <div className="tabs">
            {Object.entries(groups).map(([name, list]) => (
              <button
                key={name}
                aria-pressed={tab === name}
                onClick={() => setTab(name)}
              >
                {name}
                <span>{list.length}</span>
              </button>
            ))}
          </div>
          <div className="filters">
            <label className="search">
              <Search />
              <input
                aria-label="Search incidents"
                placeholder="Search incidents, owners or services"
                value={query}
                onChange={(e) => search(e.target.value)}
              />
            </label>
            <select
              aria-label="Filter severity"
              value={severity}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">All severities</option>
              {severities.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </div>
          <section>
            {rows.length ? (
              <>
                <div className="row labels">
                  <span>Incident</span>
                  <span>Severity</span>
                  <span>Status</span>
                  <span>Owner</span>
                  <span>Updated</span>
                </div>
                {rows.map((x) => (
                  <button key={x.id} className="row" onClick={() => open(x.id)}>
                    <span>
                      <b>{x.title}</b>
                      <small>
                        {x.affected_services.join(", ") || x.id.slice(0, 8)} ·{" "}
                        {x.events.length}{" "}
                        {x.events.length === 1 ? "event" : "events"}
                      </small>
                    </span>
                    <Badge value={x.severity} />
                    <Badge value={x.status} />
                    <span>{x.owner || "Unassigned"}</span>
                    <time>{date(x.updated_at)}</time>
                    <ChevronRight />
                  </button>
                ))}
              </>
            ) : (
              <Empty title="No matching incidents">
                <button
                  onClick={() => {
                    setTab("All");
                    search("");
                    filter("");
                  }}
                >
                  Show all on this page
                </button>
              </Empty>
            )}
          </section>
          {(offset > 0 || data.length > 100) && (
            <footer>
              Filters and totals cover page {offset / 100 + 1}
              <button
                disabled={!offset}
                onClick={() => setOffset(offset - 100)}
              >
                Previous
              </button>
              <button
                disabled={data.length <= 100}
                onClick={() => setOffset(offset + 100)}
              >
                Next
              </button>
            </footer>
          )}
        </>
      )}
    </>
  );
}
function Create({
  open,
  cancel,
}: {
  open: (s: string) => void;
  cancel?(): void;
}) {
  const [error, set] = useState(""),
    [busy, wait] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    wait(true);
    try {
      const item = await request<Incident>("/incidents", {
        title: String(f.get("title")).trim(),
        severity: f.get("severity"),
        affected_services: String(f.get("services"))
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        summary: f.get("summary"),
      });
      open(item.id);
    } catch (e) {
      set(message(e));
      wait(false);
    }
  }
  return (
    <>
      <h1>{cancel ? "New incident" : "Incidents"}</h1>
      <div className="start">
        <section>
          <form onSubmit={submit}>
            <h2>
              {cancel ? "Incident details" : "Create your first incident"}
            </h2>
            <label>
              Incident title
              <input
                name="title"
                placeholder="Checkout latency spike"
                required
                minLength={3}
                maxLength={200}
              />
            </label>
            <div className="pair">
              <label>
                Affected services
                <input name="services" placeholder="checkout, payments" />
              </label>
              <label>
                Severity
                <select name="severity" defaultValue="medium">
                  {severities.map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </label>
            </div>
            <label>
              Summary
              <textarea
                name="summary"
                maxLength={5000}
                placeholder="What changed and who is affected?"
              />
            </label>
            {error && <Feedback error={error} />}
            <div className="line">
              <button disabled={busy} className="primary">
                <Plus />
                Create incident
              </button>
              {cancel && (
                <button type="button" onClick={cancel}>
                  Cancel
                </button>
              )}
            </div>
          </form>
        </section>
        <div className="guide">
          <h2>Investigation workflow</h2>
          <ol>
            <li>
              <b>Assign an owner</b>
              <p>
                Track the incident from initial investigation through
                resolution.
              </p>
            </li>
            <li>
              <b>Record evidence</b>
              <p>
                Capture observations by service and source. Link hypotheses to
                the evidence.
              </p>
            </li>
            <li>
              <b>Share the report</b>
              <p>Download the investigation as Markdown or JSON.</p>
            </li>
          </ol>
        </div>
      </div>
    </>
  );
}
