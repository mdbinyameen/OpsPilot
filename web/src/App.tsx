import { useEffect, useState } from "react";

type Incident = { id: string; title: string; severity: string; status: string; summary: string; events: unknown[] };
type Snapshot = { uid: string; revision: string; replicas: number; ready_replicas: number; marker: string | null };
type Action = {
  id: string; action_type: string; target_identifier: string; status: string; dry_run: boolean;
  justification: string; plan_digest: string | null; rollback_due_at: string | null;
  rollback_payload: { mode?: string; before?: Snapshot; after?: number; context?: string; warning?: string; note?: string };
  applied_state?: Snapshot; restored_state?: Snapshot; execution_output?: string; evidence_ids: string[];
};
type Audit = { seq: number; timestamp: string; actor: string; status: string; detail: string };
const API = import.meta.env.VITE_OPSPILOT_API || "http://127.0.0.1:8000";
const needsAttention = ["needs_attention", "rollback_pending", "executing", "rolling_back"];
const active = ["executed", ...needsAttention];

export default function App() {
  const [items, setItems] = useState<Incident[]>([]);
  const [actions, setActions] = useState<Action[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [observed, setObserved] = useState<unknown>(null);
  const [selectedId, setSelectedId] = useState("");
  const [agentKey, setAgentKey] = useState("");
  const [approverKey, setApproverKey] = useState("");
  const [operator, setOperator] = useState("");
  const [title, setTitle] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [error, setError] = useState("");
  const [worker, setWorker] = useState(false);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now());
  const [connected, setConnected] = useState(false);
  const selected = actions.find(a => a.id === selectedId);
  async function request<T>(path: string, method = "GET", data?: unknown, human = false): Promise<T> {
    const r = await fetch(API + path, {
      method, headers: {"Content-Type": "application/json", ...(agentKey ? {"X-API-Key": agentKey} : {}),
        ...(human ? {"X-Approver-Key": approverKey} : {})},
      ...(data === undefined ? {} : {body: JSON.stringify(data)}),
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
    return r.json();
  }
  async function load() {
    try {
      const [list, incidents, health] = await Promise.all([
        request<Action[]>("/containment"), request<Incident[]>("/incidents"),
        request<{expiry_worker_healthy: boolean}>("/health"),
      ]);
      setActions(list); setItems(incidents); setWorker(health.expiry_worker_healthy); setConnected(true);
      if (selectedId) setAudit(await request<Audit[]>(`/containment/${selectedId}/audit`));
    } catch (e) { setConnected(false); setError(String(e)); }
  }
  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { setNow(Date.now()); void load(); }, 3000);
    return () => window.clearInterval(timer);
  }, [agentKey, selectedId]);
  async function run(operation: () => Promise<void>) {
    setBusy(true); setError("");
    try { await operation(); await load(); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  async function demo() {
    await run(async () => {
      const incident = await request<Incident>("/incidents", "POST", {title:"Simulated temporary scale change", severity:"low"});
      await request(`/incidents/${incident.id}/events`, "POST", {
        source:"demo", service:"demo/web", message:"Simulated change request; no live infrastructure involved.",
      });
      const evidence = await request<{fingerprint:string}[]>(`/incidents/${incident.id}/evidence`);
      const target = await request<Snapshot>("/containment/demo-target");
      const action = await request<Action>("/containment/propose", "POST", {
        incident_id:incident.id, asset_id:"demo-web", action_type:"demo_scale", target_identifier:"demo/web",
        replicas:target.replicas === 0 ? 3 : 0, evidence_ids:evidence.map(e => e.fingerprint), justification:"Demonstrate a temporary scale-down",
        ttl_minutes:1, dry_run:false,
      });
      setActions(list => [action, ...list]); setSelectedId(action.id); setAudit([]); setObserved(null);
    });
  }
  async function decide(operation: string) {
    if (!selected || !operator.trim() || !approverKey) return;
    if (!window.confirm(operation === "keep" ? "Keep this change indefinitely and cancel expiry?" :
      operation === "approve" ? "Approve the exact plan shown, including its rollback operation?" :
      `Confirm ${operation} for ${selected.target_identifier}?`)) return;
    const id = selected.id;
    await run(async () => {
      const path = `/containment/${id}/${operation}`;
      const changed = operation === "rollback"
        ? await request<Action>(path + "?operator=" + encodeURIComponent(operator), "POST", undefined, true)
        : await request<Action>(path, "POST", operation === "approve"
          ? {approver:operator, plan_digest:selected.plan_digest}
          : {operator, ...(operation === "extend" ? {minutes:5} : {})}, true);
      setActions(list => list.map(a => a.id === id ? changed : a));
    });
  }
  const controlsDisabled = busy || !operator.trim() || !approverKey;
  const remaining = selected?.rollback_due_at ? Math.max(0, Math.ceil((Date.parse(selected.rollback_due_at) - now)/1000)) : null;
  return <main>
    <header><div><h1>OpsPilot</h1><p>Review the change. Approve the inverse. Revert by default.</p></div>
      <span className={connected && worker ? "status" : "error"}>{connected ? worker ? "● Expiry worker running" : "● Worker unavailable" : "● API disconnected"}</span></header>
    <section className="metrics">
      <article><small>Pending approval</small><strong>{actions.filter(a => a.status === "pending_approval").length}</strong></article>
      <article><small>Active changes</small><strong>{actions.filter(a => a.status === "executed").length}</strong></article>
      <article><small>Recovery / attention</small><strong>{actions.filter(a => needsAttention.includes(a.status)).length}</strong></article>
    </section>
    <section className="panel">
      <div className="panel-head"><div><h2>Workspace access</h2><p>Keys remain in this page's memory. Use a separate human approver key.</p></div><button onClick={() => void load()}>Refresh</button></div>
      <div className="credentials"><label>Agent API key<input type="password" value={agentKey} onChange={e=>setAgentKey(e.target.value)} autoComplete="off" placeholder="If configured"/></label>
      <label>Approver key<input type="password" value={approverKey} onChange={e=>setApproverKey(e.target.value)} autoComplete="off" /></label>
      <label>Operator name<input value={operator} onChange={e=>setOperator(e.target.value)} /></label></div>
      {error && <p role="alert" className="error">{error}</p>}
    </section>
    <section className="panel">
      <div className="panel-head"><div><h2>Reversible actions</h2><p>Try the persisted simulation without Kubernetes or an AI provider.</p></div><button disabled={busy || !connected} onClick={() => void demo()}>Create demo proposal</button></div>
      {actions.length === 0 && <p>No proposals. Create a demo or submit an action using the API, CLI or MCP.</p>}
      {actions.map(a => <button className={`incident ${a.id === selectedId ? "selected" : ""}`} key={a.id} onClick={() => {setSelectedId(a.id); setAudit([]); setObserved(null);}}>
        <span><b>{a.target_identifier}</b><small>{a.action_type} · {a.rollback_payload.mode || "legacy"}</small></span><span className="pill">{a.status.replace(/_/g," ")}</span></button>)}
    </section>
    {selected && <section className="panel">
      <div className="panel-head"><div><h2>{selected.target_identifier}</h2><p>{selected.dry_run ? "Dry run — no mutation" : selected.rollback_payload.mode === "simulation" ? "Simulated state only" : "Live Kubernetes change"}</p></div><span className="pill">{selected.status}</span></div>
      <p>{selected.justification}</p>
      <div className="metrics plan"><article><small>Before</small><strong>{selected.rollback_payload.before?.replicas ?? "Unknown"}</strong></article>
        <article><small>Proposed replicas</small><strong>{selected.rollback_payload.after ?? "Unknown"}</strong></article>
        <article><small>Rollback restores</small><strong>{selected.rollback_payload.before?.replicas ?? "Not available"}</strong></article></div>
      {selected.rollback_payload.context && <p>Context: {selected.rollback_payload.context}</p>}
      <p>{selected.rollback_payload.warning || selected.rollback_payload.note || "Legacy action: manual review required."}</p>
      {remaining !== null && <p><b>Rollback due in {remaining}s</b> · {new Date(selected.rollback_due_at!).toLocaleString()}</p>}
      {selected.execution_output && <p className={needsAttention.includes(selected.status) ? "error" : ""}>{selected.execution_output}</p>}
      <details><summary>Exact plan, resource identity and evidence</summary><pre>{JSON.stringify({plan:selected.rollback_payload, digest:selected.plan_digest, evidence:selected.evidence_ids, applied:selected.applied_state, restored:selected.restored_state},null,2)}</pre></details>
      <div className="buttons">
        {selected.status === "pending_approval" && <><button disabled={controlsDisabled || !selected.plan_digest} onClick={() => void decide("approve")}>Approve exact plan</button><button disabled={controlsDisabled} onClick={() => void decide("reject")}>Reject</button></>}
        {active.includes(selected.status) && <button disabled={controlsDisabled} onClick={() => void decide("rollback")}>Roll back now / retry</button>}
        {selected.status === "executed" && <><button disabled={controlsDisabled || remaining === 0} onClick={() => void decide("extend")}>Extend 5 min</button><button disabled={controlsDisabled || remaining === 0} onClick={() => void decide("keep")}>Keep change</button></>}
      </div>
      {selected.rollback_payload.before && <><button disabled={busy} onClick={() => void run(async()=>setObserved(await request(`/containment/${selected.id}/state`)))}>Check current replica readiness</button>{observed !== null && <pre>{JSON.stringify(observed,null,2)}</pre>}</>}
      <h3>Audit history</h3>
      {audit.map(entry => <div className="audit" key={entry.seq}><small>{new Date(entry.timestamp).toLocaleString()} · {entry.actor} · {entry.status}</small><p>{entry.detail}</p></div>)}
    </section>}
    <section className="panel"><h2>Incident evidence</h2>
      <form onSubmit={e=>{e.preventDefault(); void run(async()=>{await request("/incidents","POST",{title,severity:"medium"});setTitle("");});}}>
        <input value={title} onChange={e=>setTitle(e.target.value)} placeholder="Incident title" aria-label="Incident title"/><button disabled={busy || title.trim().length < 3}>Create incident</button>
      </form>
      {items.map(i=><div className="audit" key={i.id}><button className="incident" onClick={()=>setIncidentId(i.id)}><b>{i.title}</b><span className="pill">{i.status}</span></button><p>{i.events.length} events</p></div>)}
      {items.find(i=>i.id===incidentId) && <div className="audit"><h3>{items.find(i=>i.id===incidentId)?.title}</h3>
        <p>{items.find(i=>i.id===incidentId)?.summary || "No summary supplied."}</p>
        <button onClick={()=>void run(async()=>{const r=await fetch(API+"/incidents/"+incidentId+"/report.md",{headers:agentKey?{"X-API-Key":agentKey}:{}});if(!r.ok)throw new Error("Report unavailable");const url=URL.createObjectURL(new Blob([await r.text()],{type:"text/markdown"}));const a=document.createElement("a");a.href=url;a.download="incident-report.md";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);})}>Download Markdown report</button></div>}
    </section>
    <footer>OpsPilot · Apache-2.0 · Single-instance alpha. Use live changes only in a disposable test namespace.</footer>
  </main>;
}
