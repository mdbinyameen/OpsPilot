import { useState } from "react";
import { Download, Plus } from "lucide-react";
import { date, Incident, message, request, useData } from "./api";
import { Badge, Feedback } from "./common";

type Evidence = {
  fingerprint: string;
  source: string;
  service: string;
  message: string;
  occurred_at: string;
  kind: string;
  severity: string;
};
type Entry = { id: number; actor: string; action: string; occurred_at: string };
const tabs = ["Evidence", "Hypotheses", "Actions", "Audit log"];
export function Investigation({
  id,
  revision,
  refresh,
}: {
  id: string;
  revision: number;
  refresh: () => void;
}) {
  const path = "/incidents/" + encodeURIComponent(id);
  const { data: item, error } = useData<Incident>(path, revision);
  const evidence = useData<Evidence[]>(path + "/evidence", revision);
  const audit = useData<Entry[]>(path + "/audit", revision);
  const [tab, select] = useState(0),
    [failure, set] = useState(""),
    [busy, wait] = useState(false);
  if (!item) return <Feedback error={error} />;
  const { claims, action_items } = item;
  async function run(work: () => Promise<void>) {
    wait(true);
    set("");
    try {
      await work();
    } catch (e) {
      set(message(e));
    } finally {
      wait(false);
    }
  }
  function save(body: unknown, event = false) {
    return run(async () => {
      await request(
        path + (event ? "/events" : ""),
        body,
        event ? "POST" : "PATCH",
      );
      refresh();
    });
  }
  function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const fields = Object.fromEntries(
      Array.from(form.entries()).map(([k, v]) => [k, String(v).trim()]),
    );
    switch (form.get("operation")) {
      case "edit":
        return save({
          owner: fields.owner,
          status: fields.status,
          summary: fields.summary,
        });
      case "event":
        return save(
          {
            service: fields.service,
            source: fields.source,
            message: fields.message,
            kind: fields.kind,
            severity: fields.severity,
          },
          true,
        );
      case "action":
        return save({
          action_items: [
            ...action_items,
            { description: fields.description, owner: fields.owner },
          ],
        });
      case "claim":
        return save({
          claims: [
            ...claims,
            {
              statement: fields.statement,
              evidence_ids: form.getAll("evidence"),
            },
          ],
        });
    }
  }
  function download(md: boolean) {
    void run(async () => {
      const result = await request<unknown>(
        path + (md ? "/report.md" : "/report"),
      );
      const url = URL.createObjectURL(
        new Blob([md ? String(result) : JSON.stringify(result, null, 2)], {
          type: md ? "text/markdown" : "application/json",
        }),
      );
      const link = document.createElement("a");
      link.href = url;
      link.download = "incident-" + id + (md ? ".md" : ".json");
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    });
  }
  return (
    <>
      <div className="heading">
        <h1>{item.title}</h1>
        <div className="line">
          <button disabled={busy} onClick={() => download(true)}>
            <Download />
            Markdown
          </button>
          <button disabled={busy} onClick={() => download(false)}>
            <Download />
            JSON
          </button>
        </div>
      </div>
      <div className="line meta">
        <Badge value={item.severity} />
        <Badge value={item.status} />
        {item.affected_services.join(", ")}
      </div>
      {failure && <Feedback error={failure} />}
      <div className="detail">
        <div>
          <div className="tabs">
            {tabs.map((name, i) => (
              <button
                key={name}
                aria-pressed={tab === i}
                onClick={() => select(i)}
              >
                {name}
              </button>
            ))}
          </div>
          <section key={tab}>
            {tab === 0 && (
              <>
                <form onSubmit={submit}>
                  <input type="hidden" name="operation" value="event" />
                  <div className="pair">
                    <label>
                      Service
                      <input
                        name="service"
                        required
                        maxLength={120}
                        defaultValue={item.affected_services[0]}
                      />
                    </label>
                    <label>
                      Source
                      <input
                        name="source"
                        required
                        maxLength={120}
                        defaultValue="manual"
                      />
                    </label>
                  </div>
                  <div className="pair">
                    <label>
                      Observation type
                      <select name="kind">
                        {[
                          "note",
                          "alert",
                          "deployment",
                          "metric",
                          "log",
                          "trace",
                          "ticket",
                        ].map((k) => (
                          <option key={k}>{k}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Event severity
                      <select name="severity">
                        {["info", "warning", "error", "critical"].map((s) => (
                          <option key={s}>{s}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <label>
                    Observation
                    <textarea
                      name="message"
                      required
                      maxLength={5000}
                      placeholder="Record what you observed. Omit credentials and personal data."
                    />
                  </label>
                  <button disabled={busy} className="primary">
                    <Plus />
                    Add evidence
                  </button>
                </form>
                {!evidence.data ? (
                  <Feedback error={evidence.error} />
                ) : evidence.data.length === 0 ? (
                  <p>No evidence recorded.</p>
                ) : (
                  [...evidence.data].reverse().map((x) => (
                    <div className="entry" key={x.fingerprint}>
                      <b>
                        {x.service} · {x.kind} · {x.severity}
                      </b>
                      <small>
                        {x.source} · {date(x.occurred_at)}
                      </small>
                      <p>{x.message}</p>
                      <code>{x.fingerprint}</code>
                    </div>
                  ))
                )}
              </>
            )}
            {tab === 1 && (
              <>
                <form onSubmit={submit}>
                  <input type="hidden" name="operation" value="claim" />
                  <label>
                    Hypothesis
                    <textarea name="statement" required maxLength={1000} />
                  </label>
                  {evidence.data?.length ? (
                    <fieldset>
                      <legend>Link evidence</legend>
                      {evidence.data.map((x) => (
                        <label className="line" key={x.fingerprint}>
                          <input
                            name="evidence"
                            type="checkbox"
                            value={x.fingerprint}
                          />
                          {x.service} · {x.message.slice(0, 100)}
                        </label>
                      ))}
                    </fieldset>
                  ) : null}
                  <button disabled={busy} className="primary">
                    Propose hypothesis
                  </button>
                </form>
                {claims.map((x) => (
                  <div className="entry" key={x.id}>
                    <Badge value={x.status} />
                    <p>{x.statement}</p>
                    {x.evidence_ids.map((k) => (
                      <small key={k}>
                        {evidence.data?.find((v) => v.fingerprint === k)
                          ?.message || k}
                      </small>
                    ))}
                  </div>
                ))}
              </>
            )}
            {tab === 2 && (
              <>
                <form onSubmit={submit}>
                  <input type="hidden" name="operation" value="action" />
                  <label>
                    Follow-up action
                    <input required name="description" maxLength={500} />
                  </label>
                  <label>
                    Action owner
                    <input name="owner" maxLength={120} />
                  </label>
                  <button disabled={busy} className="primary">
                    Add action
                  </button>
                </form>
                {action_items.map((x) => (
                  <div className="entry" key={x.id}>
                    <label className="line">
                      <input
                        type="checkbox"
                        disabled={busy}
                        checked={x.status === "done"}
                        onChange={() =>
                          save({
                            action_items: action_items.map((a) =>
                              a.id === x.id
                                ? {
                                    ...x,
                                    status:
                                      a.status === "done" ? "open" : "done",
                                  }
                                : a,
                            ),
                          })
                        }
                      />
                      {x.description}
                    </label>
                    <small>{x.owner || "Unassigned"}</small>
                  </div>
                ))}
              </>
            )}
            {tab === 3 &&
              (!audit.data ? (
                <Feedback error={audit.error} />
              ) : audit.data.length ? (
                [...audit.data].reverse().map((x) => (
                  <div className="entry" key={x.id}>
                    <b>{x.action}</b>
                    <small>
                      {x.actor} · {date(x.occurred_at)}
                    </small>
                  </div>
                ))
              ) : (
                <p>No audit records for this incident.</p>
              ))}
          </section>
        </div>
        <section>
          <form onSubmit={submit}>
            <h2>Incident details</h2>
            <input type="hidden" name="operation" value="edit" />
            <label>
              Status
              <select name="status" defaultValue={item.status}>
                {["open", "investigating", "monitoring", "resolved"].map(
                  (s) => (
                    <option key={s}>{s}</option>
                  ),
                )}
              </select>
            </label>
            <label>
              Owner
              <input
                name="owner"
                placeholder="Unassigned"
                maxLength={120}
                defaultValue={item.owner}
              />
            </label>
            <label>
              Summary
              <textarea
                name="summary"
                defaultValue={item.summary}
                maxLength={5000}
              />
            </label>
            <button disabled={busy}>Save details</button>
            <small>Updated {date(item.updated_at)}</small>
            <code>{id}</code>
          </form>
        </section>
      </div>
    </>
  );
}
