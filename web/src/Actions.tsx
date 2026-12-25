import { useCallback, useEffect, useState } from "react";
import { date, Me, message, request } from "./api";
import { Badge, Empty, Feedback } from "./common";

type Snapshot = {
  replicas: number;
  ready_replicas: number;
  managed_by?: string | null;
};
type Action = {
  id: string;
  incident_id: string;
  action_type: string;
  target_identifier: string;
  status: string;
  dry_run: boolean;
  justification: string;
  proposed_by: string;
  approved_by: string | null;
  plan_digest: string | null;
  rollback_due_at: string | null;
  ttl_minutes: number;
  replicas: number;
  created_at: string;
  execution_output: string | null;
  evidence_ids: string[];
  rollback_payload: {
    mode?: string;
    before?: Snapshot | null;
    context?: string | null;
    warning?: string;
    note?: string;
  };
};
type Entry = {
  seq: number;
  timestamp: string;
  actor: string;
  status: string;
  detail: string;
};
type State = {
  observed: Snapshot;
  expected_replicas: number;
  desired_state_matches: boolean;
  replicas_ready: boolean;
};
const recovering = [
  "needs_attention",
  "rollback_pending",
  "executing",
  "rolling_back",
];

export function Actions({
  revision,
  me,
  open,
}: {
  revision: number;
  me?: Me;
  open: (id: string) => void;
}) {
  const [list, setList] = useState<Action[]>(),
    [worker, setWorker] = useState(true),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [key, setKey] = useState(""),
    [operator, setOperator] = useState("");
  const load = useCallback(async () => {
    try {
      const [actions, health] = await Promise.all([
        request<Action[]>("/containment"),
        request<{ expiry_worker_healthy: boolean }>("/health"),
      ]);
      setList(actions);
      setWorker(health.expiry_worker_healthy);
      return true;
    } catch (e) {
      setError(message(e));
      return false;
    }
  }, []);
  useEffect(() => {
    load().then((ok) => ok && setError(""));
    const timer = window.setInterval(load, 5000);
    return () => window.clearInterval(timer);
  }, [load, revision]);
  // The shared approver key stays in this page's memory only.
  const shared = me?.role !== "approver" && me?.shared;
  const approver = me?.role === "approver" || (!!key && !!operator.trim());
  async function run(work: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await work();
      await load();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  function decide(action: Action, operation: string, question: string) {
    if (!window.confirm(question)) return;
    const path = `/containment/${action.id}/${operation}`;
    const body =
      operation === "approve"
        ? { approver: operator, plan_digest: action.plan_digest }
        : operation === "rollback"
          ? undefined
          : { operator, ...(operation === "extend" ? { minutes: 5 } : {}) };
    const query =
      operation === "rollback"
        ? "?operator=" + encodeURIComponent(operator)
        : "";
    run(() =>
      request(
        path + query,
        body,
        "POST",
        60000,
        shared ? { "X-Approver-Key": key } : {},
      ),
    );
  }
  const demo = () =>
    run(async () => {
      const { id } = await request<{ id: string }>("/incidents", {
        title: "Simulated temporary scale change",
        severity: "low",
      });
      await request(`/incidents/${id}/events`, {
        source: "demo",
        service: "demo/web",
        message: "Simulated change request. No live infrastructure involved.",
      });
      const evidence = await request<{ fingerprint: string }[]>(
        `/incidents/${id}/evidence`,
      );
      const target = await request<Snapshot>("/containment/demo-target");
      await request("/containment/propose", {
        incident_id: id,
        asset_id: "demo-web",
        action_type: "demo_scale",
        target_identifier: "demo/web",
        replicas: target.replicas === 0 ? 3 : 0,
        evidence_ids: evidence.map((e) => e.fingerprint),
        justification: "Demonstrate a temporary scale-down",
        ttl_minutes: 1,
        dry_run: false,
      });
    });
  return (
    <>
      <div className="heading">
        <div>
          <h1>Reversible actions</h1>
          <p>
            Approve an exact plan. It rolls back at its deadline unless you keep
            it.
          </p>
        </div>
        {me?.role !== "viewer" && (
          <button disabled={busy} onClick={demo}>
            Create demo proposal
          </button>
        )}
      </div>
      {!worker && (
        <Feedback error="The expiry worker is not running. Live changes are refused and deadlines are not enforced." />
      )}
      {error && <Feedback error={error} />}
      {shared && (
        <div className="filters">
          <label>
            Approver key
            <input
              type="password"
              autoComplete="off"
              value={key}
              onChange={(e) => setKey(e.target.value)}
            />
          </label>
          <label>
            Your name
            <input
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
            />
          </label>
        </div>
      )}
      <section>
        {!list ? (
          !error && <Feedback />
        ) : !list.length ? (
          <Empty title="No proposed actions">
            <p>
              Create a demo proposal, or submit one from an agent, the CLI or
              the API.
            </p>
          </Empty>
        ) : (
          list.map((action) => (
            <ActionRow
              key={action.id}
              action={action}
              disabled={busy || !approver}
              canDecide={approver}
              decide={decide}
              open={open}
            />
          ))
        )}
      </section>
    </>
  );
}

function ActionRow({
  action,
  disabled,
  canDecide,
  decide,
  open,
}: {
  action: Action;
  disabled: boolean;
  canDecide: boolean;
  decide: (action: Action, operation: string, question: string) => void;
  open: (id: string) => void;
}) {
  const [details, setDetails] = useState<{ audit: Entry[]; state?: State }>(),
    [error, setError] = useState("");
  const plan = action.rollback_payload,
    before = plan.before?.replicas ?? "unknown";
  const summary = `${action.target_identifier}: ${before} to ${action.replicas} replicas`;
  async function inspect() {
    try {
      const [audit, state] = await Promise.all([
        request<Entry[]>(`/containment/${action.id}/audit`),
        plan.before
          ? request<State>(`/containment/${action.id}/state`).catch(
              () => undefined,
            )
          : undefined,
      ]);
      setDetails({ audit, state });
      setError("");
    } catch (e) {
      setError(message(e));
    }
  }
  const executed = action.status === "executed";
  return (
    <div className="entry">
      <div className="line">
        <b>{action.target_identifier}</b>
        <Badge value={action.dry_run ? "dry_run" : plan.mode || "legacy"} />
        <Badge value={action.status} />
      </div>
      <p>
        Replicas {before} → {action.replicas}. Rollback restores {before}.
      </p>
      <p>{action.justification}</p>
      {plan.before?.managed_by && (
        <p>
          <b>Managed by {plan.before.managed_by}.</b> It may undo this change
          early if Git sets replicas.
        </p>
      )}
      <small>
        {plan.context && `Cluster ${plan.context} · `}
        Proposed by {action.proposed_by} on {date(action.created_at)}
        {action.approved_by && ` · Approved by ${action.approved_by}`}
      </small>
      {executed && action.rollback_due_at && (
        <p>Rolls back {date(action.rollback_due_at)}</p>
      )}
      {action.execution_output &&
        (recovering.includes(action.status) ? (
          <Feedback error={action.execution_output} />
        ) : (
          <p>{action.execution_output}</p>
        ))}
      <div className="line">
        {canDecide && action.status === "pending_approval" && (
          <>
            <button
              disabled={disabled || !action.plan_digest}
              onClick={() =>
                decide(
                  action,
                  "approve",
                  `Approve this exact plan?\n\n${summary}\nMode: ${action.dry_run ? "dry run" : plan.mode}\nCluster: ${plan.context || "none"}\nRolls back after ${action.ttl_minutes} minutes${plan.warning ? `\nWarning: ${plan.warning}` : ""}`,
                )
              }
            >
              Approve exact plan
            </button>
            <button
              disabled={disabled}
              onClick={() => decide(action, "reject", `Reject ${summary}?`)}
            >
              Reject
            </button>
          </>
        )}
        {canDecide && (executed || recovering.includes(action.status)) && (
          <button
            disabled={disabled}
            onClick={() =>
              decide(action, "rollback", `Restore ${before} replicas now?`)
            }
          >
            Roll back now
          </button>
        )}
        {canDecide && executed && (
          <>
            <button
              disabled={disabled}
              onClick={() =>
                decide(action, "extend", "Extend the deadline by 5 minutes?")
              }
            >
              Extend 5 min
            </button>
            <button
              disabled={disabled}
              onClick={() =>
                decide(
                  action,
                  "keep",
                  "Keep this change and cancel automatic rollback?",
                )
              }
            >
              Keep change
            </button>
          </>
        )}
        <button onClick={() => open(action.incident_id)}>View incident</button>
      </div>
      {error && <Feedback error={error} />}
      <details onToggle={(e) => e.currentTarget.open && inspect()}>
        <summary>Plan, current state and history</summary>
        {details?.state && (
          <p>
            Now {details.state.observed.replicas} desired,{" "}
            {details.state.observed.ready_replicas} ready. Expected{" "}
            {details.state.expected_replicas}.
          </p>
        )}
        {details?.audit.map((entry) => (
          <p key={entry.seq}>
            <small>
              {date(entry.timestamp)} · {entry.actor} ·{" "}
              {entry.status.replace(/_/g, " ")}
            </small>
            <br />
            {entry.detail}
          </p>
        ))}
        <p>{plan.warning || plan.note}</p>
        <pre>
          {JSON.stringify(
            {
              id: action.id,
              digest: action.plan_digest,
              plan,
              evidence: action.evidence_ids,
            },
            null,
            2,
          )}
        </pre>
      </details>
    </div>
  );
}
