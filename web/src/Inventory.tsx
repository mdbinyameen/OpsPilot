import { useState } from "react";
import { Search } from "lucide-react";
import { date, message, request, useData } from "./api";
import { Badge, Empty, Feedback } from "./common";

type Asset = {
  id: string;
  name: string;
  owner: string;
  environment: string;
  internet_facing: boolean;
  deployed_version: string;
};
type Finding = {
  id: string;
  cve_id: string;
  title: string;
  severity: string;
  package: string;
  installed_version: string;
  fixed_version: string;
  affected_assets: string[];
  known_exploited: boolean;
  source: string;
};
type Sbom = {
  id: string;
  asset_id: string;
  format: string;
  components: { name: string; version: string }[];
};
type Crypto = {
  id: string;
  name: string;
  algorithm: string;
  pqc_status: string;
  migration_owner: string;
  migration_target: string;
};
type RecordItem = {
  id: string;
  incident_id: string;
  target_identifier: string;
  status: string;
  dry_run: boolean;
  action_type: string;
  justification: string;
  rollback_due_at: string;
  created_at: string;
  kube_context: string | null;
  proposed_by: string;
  approved_by: string | null;
  ttl_minutes: number;
};
const paths = ["vulnerabilities", "assets", "sbom", "cryptography"];
const names = ["Vulnerabilities", "Assets", "SBOMs", "Cryptography"];
export function Inventory({
  containment,
  revision,
  open,
  refresh,
  approver,
}: {
  containment: boolean;
  revision: number;
  refresh: () => void;
  approver: boolean;
  open: (s: string) => void;
}) {
  const [tab, select] = useState(0),
    [q, search] = useState("");
  const path = containment ? "/containment" : "/security/" + paths[tab];
  const records = useData<(Asset | Finding | Sbom | Crypto | RecordItem)[]>(
    path,
    revision,
  );
  const assets = useData<Asset[]>("/security/assets", revision);
  const byId = new Map(assets.data?.map((a) => [a.id, a]));
  const matches = (v: unknown) =>
    JSON.stringify(v).toLowerCase().includes(q.trim().toLowerCase());
  const rows = records.data?.filter(
    (x) =>
      matches(x) ||
      ("affected_assets" in x &&
        x.affected_assets.some((id) => matches(byId.get(id) || id))) ||
      ("asset_id" in x && matches(byId.get(x.asset_id) || x.asset_id)),
  );
  return (
    <>
      <h1>{containment ? "Containment" : "Security inventory"}</h1>
      {containment ? (
        <p>
          {approver
            ? "Review each proposal before approving. Live actions change the cluster."
            : "Proposals and rollback status. Approving needs the approver role."}
        </p>
      ) : (
        <div className="tabs">
          {names.map((name, i) => (
            <button
              key={name}
              aria-pressed={tab === i}
              onClick={() => {
                select(i);
                search("");
              }}
            >
              {name}
            </button>
          ))}
        </div>
      )}
      <div className="filters">
        <label className="search">
          <Search />
          <input
            type="search"
            placeholder="Search records"
            aria-label="Search records"
            value={q}
            onChange={(e) => search(e.target.value)}
          />
        </label>
        <span>{rows && rows.length + " records"}</span>
      </div>
      {!containment && assets.error && tab !== 1 && (
        <Feedback error={assets.error} />
      )}
      <section>
        {!rows ? (
          <Feedback error={records.error} />
        ) : !rows.length ? (
          <Empty
            title={
              q
                ? "No matching records"
                : containment
                  ? "No containment proposals"
                  : "No " + names[tab].toLowerCase() + " recorded"
            }
          >
            {q ? (
              <button onClick={() => search("")}>Clear search</button>
            ) : containment ? (
              <p>
                Evidence-backed proposals submitted through the API appear here.
              </p>
            ) : (
              <p>
                Submit inventory through <code>POST {path}</code> using the API
                reference.
              </p>
            )}
          </Empty>
        ) : (
          rows.map((x) => (
            <div key={x.id} className="entry">
              {"dry_run" in x ? (
                <>
                  <div className="line">
                    <b>{x.target_identifier}</b>
                    <Badge value={x.dry_run ? "dry_run" : "live"} />
                    <Badge value={x.status} />
                  </div>
                  <small>
                    {x.action_type} · {date(x.created_at)} · {x.id}
                  </small>
                  <p>{x.justification}</p>
                  {x.rollback_due_at && (
                    <p>Rollback due {date(x.rollback_due_at)}</p>
                  )}
                  <small>
                    Cluster {x.kube_context || "default credentials"} · Proposed
                    by {x.proposed_by}
                    {x.approved_by && " · Approved by " + x.approved_by}
                  </small>
                  {approver && <Decision record={x} refresh={refresh} />}
                  <button onClick={() => open(x.incident_id)}>
                    View incident
                  </button>
                </>
              ) : "cve_id" in x ? (
                <>
                  <div className="line">
                    <b>{x.cve_id}</b>
                    <Badge value={x.severity} />
                    {x.known_exploited && <Badge value="known_exploited" />}
                  </div>
                  <p>{x.title}</p>
                  <small>
                    {x.source} · {x.package} {x.installed_version} ·{" "}
                    {x.fixed_version
                      ? "Fixed in " + x.fixed_version
                      : "No fix version supplied"}
                  </small>
                  <h3>Affected assets ({x.affected_assets.length})</h3>
                  {x.affected_assets.map((id) => {
                    const a = byId.get(id);
                    return (
                      <p key={id}>
                        {a
                          ? [
                              a.name,
                              a.environment,
                              a.owner || "Unassigned",
                              a.internet_facing
                                ? "Internet-facing"
                                : "Internal",
                            ].join(" · ")
                          : id}
                      </p>
                    );
                  })}
                </>
              ) : "components" in x ? (
                <details>
                  <summary>
                    {byId.get(x.asset_id)?.name || x.asset_id} · {x.format} ·{" "}
                    {x.components.length} components
                  </summary>
                  {x.components.map((c, i) => (
                    <p key={i}>
                      {c.name} {c.version}
                    </p>
                  ))}
                </details>
              ) : "algorithm" in x ? (
                <>
                  <div className="line">
                    <b>{x.name}</b>
                    <Badge value={x.pqc_status} />
                  </div>
                  <p>
                    {x.algorithm} · {x.migration_owner || "Unassigned"} ·{" "}
                    {x.migration_target || "No migration target"}
                  </p>
                </>
              ) : (
                <>
                  <div className="line">
                    <b>{x.name}</b>
                    <Badge value={x.environment} />
                    {x.internet_facing && <Badge value="internet_facing" />}
                  </div>
                  <p>
                    {x.owner || "Unassigned"} ·{" "}
                    {x.deployed_version || "Version unknown"}
                  </p>
                  <code>{x.id}</code>
                </>
              )}
            </div>
          ))
        )}
      </section>
    </>
  );
}
function Decision({
  record,
  refresh,
}: {
  record: RecordItem;
  refresh: () => void;
}) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function run(label: string, path: string, body?: unknown) {
    const cluster = record.kube_context || "default credentials";
    const detail = `${label}?\n\n${record.action_type} on ${record.target_identifier}\nCluster: ${cluster}\nAutomatic rollback after ${record.ttl_minutes} minutes`;
    if (!window.confirm(detail)) return;
    setBusy(true);
    setError("");
    try {
      // Execution waits for the cluster to confirm the result.
      await request(`/containment/${record.id}/${path}`, body, "POST", 240000);
      refresh();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  const pending = ["pending_approval", "approved"].includes(record.status);
  const active =
    ["executed", "rollback_failed"].includes(record.status) ||
    (record.status === "failed" && !!record.rollback_due_at);
  return (
    <>
      {error && <Feedback error={error} />}
      {busy && <p role="status">Waiting for the cluster…</p>}
      <div className="line">
        {pending && (
          <button
            disabled={busy}
            onClick={() => run("Approve live", "approve", { force_live: true })}
          >
            Approve live
          </button>
        )}
        {pending && record.dry_run && (
          <button
            disabled={busy}
            onClick={() => run("Approve dry run", "approve", {})}
          >
            Approve dry run
          </button>
        )}
        {pending && (
          <button disabled={busy} onClick={() => run("Reject", "reject")}>
            Reject
          </button>
        )}
        {active && (
          <button disabled={busy} onClick={() => run("Roll back", "rollback")}>
            Roll back
          </button>
        )}
      </div>
    </>
  );
}
