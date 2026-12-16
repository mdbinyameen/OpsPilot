import { useEffect, useState } from "react";

type Incident = { id: string; title: string; severity: string; status: string; summary: string; created_at: string; events: unknown[] };
const API = import.meta.env.VITE_OPSPILOT_API || "http://127.0.0.1:8000";
const API_KEY = import.meta.env.VITE_OPSPILOT_API_KEY || "";
const apiHeaders = (): HeadersInit => ({
  "Content-Type": "application/json",
  ...(API_KEY ? { "X-API-Key": API_KEY } : {}),
});

export default function App() {
  const [items, setItems] = useState<Incident[]>([]);
  const [title, setTitle] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Incident | null>(null);
  async function load() {
    try { const r = await fetch(`${API}/incidents`, { headers: apiHeaders() }); if (!r.ok) throw new Error(`API returned ${r.status}`); setItems(await r.json()); setError(""); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not connect to API"); }
  }
  useEffect(() => { void load(); }, []);
  async function create(e: React.FormEvent) {
    e.preventDefault(); if (title.trim().length < 3) return;
    const r = await fetch(`${API}/incidents`, { method: "POST", headers: apiHeaders(), body: JSON.stringify({title, severity:"medium"}) });
    if (!r.ok) { setError("Could not create incident"); return; }
    setTitle(""); await load();
  }
  async function inspect(item: Incident) {
    const r = await fetch(`${API}/incidents/${item.id}`, { headers: apiHeaders() });
    if (r.ok) setSelected(await r.json());
  }
  return <main>
    <header><div><span className="eyebrow">OPEN-SOURCE INCIDENT INTELLIGENCE</span><h1>OpsPilot</h1><p>Turn operational signals into an evidence-backed incident timeline.</p></div><span className="status">● Local workspace</span></header>
    <section className="metrics"><article><small>ACTIVE INCIDENTS</small><strong>{items.filter(x=>x.status!=="resolved").length}</strong></article><article><small>TOTAL INCIDENTS</small><strong>{items.length}</strong></article><article><small>API</small><strong className="api">Connected when loaded</strong></article></section>
    <section className="panel"><div className="panel-head"><div><h2>Incidents</h2><p>Track investigations and generate postmortems.</p></div><button onClick={()=>void load()}>Refresh</button></div>
      <form onSubmit={create}><input value={title} onChange={e=>setTitle(e.target.value)} placeholder="New incident title (e.g. Checkout latency)" aria-label="Incident title"/><button type="submit">Create incident</button></form>
      {error && <p className="error">API connection: {error}. Start the API with <code>opspilot serve</code>.</p>}
      {items.length===0 ? <div className="empty"><strong>No incidents yet</strong><p>Create your first incident or use the CLI to ingest events.</p></div> :
        <div className="table">{items.map(item=><button className="incident" key={item.id} onClick={()=>void inspect(item)}><span><b>{item.title}</b><small>{item.id.slice(0,8)} · {new Date(item.created_at).toLocaleString()}</small></span><span className={`pill ${item.severity}`}>{item.severity}</span><span className="pill">{item.status}</span></button>)}</div>}
    </section>
    {selected && <section className="panel"><div className="panel-head"><div><h2>{selected.title}</h2><p>{selected.id}</p></div><button onClick={()=>setSelected(null)}>Close</button></div><p>{selected.summary || "No summary supplied."}</p><p>{selected.events.length} events recorded.</p><button onClick={async () => {
      const r = await fetch(`${API}/incidents/${selected.id}/report.md`, { headers: apiHeaders() });
      if (r.ok) window.open(URL.createObjectURL(new Blob([await r.text()], { type: "text/markdown" })), "_blank");
    }}>Open Markdown investigation report ↗</button></section>}
    <footer>OpsPilot · Apache-2.0 · Incident data stays in your configured API database.</footer>
  </main>;
}
