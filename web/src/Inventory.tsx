import { useState } from "react";
import { Search } from "lucide-react";
import { useData } from "./api";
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
const paths = ["vulnerabilities", "assets", "sbom", "cryptography"];
const names = ["Vulnerabilities", "Assets", "SBOMs", "Cryptography"];
export function Inventory({ revision }: { revision: number }) {
  const [tab, select] = useState(0),
    [q, search] = useState("");
  const path = "/security/" + paths[tab];
  const records = useData<(Asset | Finding | Sbom | Crypto)[]>(path, revision);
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
      <h1>Security inventory</h1>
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
      {assets.error && tab !== 1 && <Feedback error={assets.error} />}
      <section>
        {!rows ? (
          <Feedback error={records.error} />
        ) : !rows.length ? (
          <Empty
            title={
              q
                ? "No matching records"
                : "No " + names[tab].toLowerCase() + " recorded"
            }
          >
            {q ? (
              <button onClick={() => search("")}>Clear search</button>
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
              {"cve_id" in x ? (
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
