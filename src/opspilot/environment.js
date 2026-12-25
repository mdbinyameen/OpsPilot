// Shared by the offline report and React shell. Inventory values are always text.
class OpsPilotEnvironment extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
  }
  set data(snapshot) {
    const root = this.shadowRoot;
    const lastInput = root.querySelector(
      "input[aria-label='Search inventory']",
    );
    const previousQuery = lastInput?.value || "";
    const previousSource =
      root.querySelector("select")?.selectedOptions[0]?.textContent;
    const previousFocus = root.activeElement?.getAttribute("aria-label");
    const previousScroll = Array.from(
      root.querySelectorAll(".signal"),
      (el) => el.scrollTop,
    );
    root.innerHTML = `<style>
    :host{display:block;font:14px/1.5 "Inter Variable",system-ui,sans-serif;color:#172739;overflow-wrap:anywhere;--muted:#53657a;--line:#dce2e9}
    *{box-sizing:border-box}
    header, .controls, .line{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
    h1,h2,p{margin:0}h1{font-size:29px;letter-spacing:-.035em}h2{font-size:17px;letter-spacing:-.02em}
    small,p,time{color:var(--muted);font-size:13px}p{margin-top:5px}
    code{background:#e6eef1;padding:3px 6px;border-radius:4px}
    .grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(268px,31%);gap:24px;margin:26px 0;align-items:start}
    section,aside{min-width:0}
    .box{background:white;border:1px solid var(--line);border-radius:12px;overflow:hidden;margin-top:14px}
    .controls{margin-top:14px}
    input,select{font:inherit;border:1px solid #ccd6df;border-radius:7px;padding:9px 11px;min-width:0;color:inherit;background:white;max-width:100%}
    input{flex:1 1 160px}
    .source{display:block;width:100%;border:none;background:white;text-align:left;font:inherit;color:inherit;cursor:pointer;padding:14px 16px}
    .source:hover,.source[aria-pressed=true]{background:#e8f5f2}
    .source+.source,.row+.row{border-top:1px solid var(--line)}
    .source small{display:block;margin-top:4px}
    .tag{font-weight:600;font-size:12px;color:#455d77;background:#edf1f6;padding:2px 7px;border-radius:5px}
    .Read{color:#006653;background:#dff6ef}.Failed,.Partial{color:#91410e;background:#fff0df}
    .row{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:14px;padding:15px 18px;align-items:center}
    .row small{display:block;margin-top:3px}
    .head{background:#f9fafb;color:var(--muted);font-weight:600;font-size:12px;padding-block:12px}
    #kinds{justify-content:flex-start;gap:6px}
    #kinds button{background:white;color:#44536b;font:inherit;font-size:12px;border:1px solid var(--line);padding:6px 10px;cursor:pointer;border-radius:6px}
    #kinds button[aria-pressed=true]{background:#00695d;color:white;border-color:#00695d}
    .empty{padding:26px}
    details{margin-top:14px;color:var(--muted)}summary{cursor:pointer}
    #monitor:not(:empty){margin-top:24px}
    .signals{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));margin-top:15px;border:1px solid var(--line);background:white;border-radius:12px;overflow:hidden}
    .signal{max-height:360px;overflow:auto;padding:17px 20px}
    .signal+.signal{border-left:1px solid var(--line)}
    .signal h2{font-size:15px}
    .signal input{width:100%;margin-top:13px}
    .signal p{margin-top:8px}
    .finding{padding:14px 0 4px;margin-top:12px;border-top:1px solid var(--line)}
    .finding small{display:block;margin-top:4px;font-size:12px}
    .flow{display:flex;align-items:center;gap:12px}
    .flow b{min-width:0}
    .flow span{color:#00695d;font-size:20px}
    .High{color:#9e2137;background:#ffe8eb}.Warning{background:#fff0dc;color:#90400e}
    .impact{color:#ac283d;font-weight:600}
    .strip,.cells{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
    .strip{margin:10px 0}
    .cells{gap:3px}
    .cells span{width:7px;height:17px;border-radius:2px;background:#a5b2c4}
    .cells .bad{background:#b73046}.cells .attention{background:#c1761c}.cells .ok{background:#12806c}
    .caution{background:#fff3dd;color:#764008;padding:9px 13px;border-radius:6px}
    @media(max-width:790px){.signals{grid-template-columns:1fr}.signal+.signal{border-left:none;border-top:1px solid var(--line)}}
    .mark{color:#00695d;font-weight:750;margin-bottom:15px}
    @media(max-width:850px){.grid{grid-template-columns:1fr}}
    @media(max-width:530px){.row{grid-template-columns:1fr;gap:5px}.head{display:none}h1{font-size:25px}}
    </style>
    <header><h1>Environment</h1><time></time></header>
    <p id="summary"></p><div id="monitor"></div>
    <div class="grid"><section><div class="line"><h2>Resource inventory</h2><small id="count"></small></div>
    <div class="controls"><input type="search" aria-label="Search inventory" placeholder="Search resources and contexts"><select aria-label="Source"><option value="">All sources</option></select></div>
    <div class="controls" id="kinds"></div><div class="box" id="rows"></div></section>
    <aside><h2>Discovery coverage</h2><div id="coverage" class="box"></div><details><summary></summary><div id="absent"></div></details></aside></div>
    <p>Ask your agent to sync MCP inventory for host connections. Run <code>opspilot init --only mcp</code> to refresh direct servers or <code>opspilot init</code> to include local CLIs.</p>`;
    const find = (s) => root.querySelector(s);
    const node = (parent, tag, text, cls = "") => {
      const n = document.createElement(tag);
      n.textContent = text;
      n.className = cls;
      parent.append(n);
      return n;
    };
    if (location.protocol === "file:") {
      const mark = node(root, "div", "OpsPilot   /   Local snapshot", "mark");
      root.prepend(mark);
    }
    renderMonitoring(root, snapshot, node);
    if (!snapshot.observed_at) {
      find(".grid").remove();
      find("#summary").textContent =
        "No inventory yet. Start discovery from a trusted checkout using the CLI or the discover_environment MCP tool.";
      return;
    }
    find("time").textContent =
      "Snapshot · " + new Date(snapshot.observed_at).toLocaleString();
    const sources = snapshot.sources;
    const items = sources.flatMap((s) =>
      s.items.map((r) => ({ ...r, source: s.name, key: s.key })),
    );
    const count = (status) => sources.filter((s) => s.status === status).length;
    const issues = count("Failed") + count("Partial");
    const plural = (n, label) => n + " " + label + (n === 1 ? "" : "s");
    find("#summary").textContent = [
      plural(items.length, "record"),
      plural(count("Read"), "successful read"),
      issues + " incomplete or failed",
      count("Listed") + " listed only",
    ].join("   ·   ");
    const absent = count("Unavailable");
    find("details").hidden = !absent;
    find("summary").textContent = plural(absent, "unavailable tool");
    const input = find('input[aria-label="Search inventory"]'),
      select = find("select"),
      rows = find("#rows");
    input.value = previousQuery;
    let kind = this.selectedKind || "";
    const buttons = [];
    const kinds = new Map();
    for (const r of items) kinds.set(r.kind, (kinds.get(r.kind) || 0) + 1);
    if (!kinds.has(kind) || kinds.size > 12 || kinds.size <= 1) kind = "";
    if (kinds.size > 1 && kinds.size <= 12) {
      for (const [name, total] of [["", items.length], ...kinds]) {
        const button = node(
          find("#kinds"),
          "button",
          (name || "All") + " · " + total,
        );
        button.value = name;
        button.onclick = () => {
          kind = name;
          select.value = "";
          input.value = "";
          render();
        };
      }
    } else find("#kinds").hidden = true;
    function render() {
      root.host.selectedKind = kind;
      const query = input.value.toLowerCase().trim();
      find("#kinds")
        .querySelectorAll("button")
        .forEach((b) =>
          b.setAttribute("aria-pressed", String(kind === b.value)),
        );
      const matches = items.filter(
        (r) =>
          (!kind || r.kind === kind) &&
          (!select.value || select.value === r.key) &&
          [r.source, r.name, r.kind, r.scope, r.detail]
            .join(" ")
            .toLowerCase()
            .includes(query),
      );
      find("#count").textContent = matches.length + " of " + items.length;
      buttons.forEach((b) =>
        b.setAttribute("aria-pressed", String(b.value === select.value)),
      );
      rows.replaceChildren();
      if (!matches.length) {
        const source = sources.find((s) => s.key === select.value);
        node(
          rows,
          "p",
          query
            ? "No matching resources."
            : source
              ? "No records here. " + source.note
              : "No records returned. Check coverage or ask your agent to sync its connected MCP servers.",
          "empty",
        );
        return;
      }
      const header = node(rows, "div", "", "row head");
      for (const label of ["Resource", "Source", "Details"])
        node(header, "span", label);
      for (const r of matches) {
        const row = node(rows, "div", "", "row");
        const title = node(row, "div", "");
        node(title, "b", r.name);
        node(title, "small", r.kind);
        const source = node(row, "div", r.source);
        node(source, "small", r.scope);
        node(row, "span", r.detail || "—");
      }
    }
    for (const s of sources) {
      if (s.status === "Unavailable") {
        node(find("#absent"), "p", s.note);
        continue;
      }
      node(select, "option", s.name).value = s.key;
      const b = node(find("#coverage"), "button", "", "source");
      b.value = s.key;
      const line = node(b, "div", "", "line");
      node(line, "b", s.name + " · " + s.items.length);
      node(line, "span", s.status, "tag " + s.status);
      node(b, "small", s.note);
      if (s.observed_at)
        node(
          b,
          "small",
          "Observed " + new Date(s.observed_at).toLocaleString(),
        );
      b.onclick = () => {
        kind = "";
        select.value = select.value === s.key ? "" : s.key;
        input.value = "";
        render();
      };
      buttons.push(b);
    }
    for (const option of select.options)
      if (option.textContent === previousSource) select.value = option.value;
    input.oninput = render;
    select.onchange = () => {
      kind = "";
      render();
    };
    render();
    root
      .querySelectorAll(".signal")
      .forEach((el, i) => (el.scrollTop = previousScroll[i] || 0));
    if (previousFocus)
      Array.from(root.querySelectorAll("[aria-label]"))
        .find((el) => el.getAttribute("aria-label") === previousFocus)
        ?.focus({ preventScroll: true });
  }
}
if (!customElements.get("opspilot-environment"))
  customElements.define("opspilot-environment", OpsPilotEnvironment);

function renderMonitoring(root, snapshot, node) {
  const { monitor, analysis } = snapshot;
  const panel = root.querySelector("#monitor");
  if (!monitor && !analysis) return;
  const heading = node(panel, "div", "", "line");
  const status = node(heading, "div", "", "line");
  node(status, "h2", monitor ? "MCP monitoring" : "Inventory analysis");
  if (monitor) {
    const running = monitor.state === "Running";
    node(status, "span", monitor.state, "tag " + (running ? "Read" : "Failed"));
    node(
      heading,
      "small",
      monitor.checked_at
        ? "Last check " +
            new Date(monitor.checked_at).toLocaleTimeString() +
            " · " +
            monitor.interval +
            "s interval"
        : "Waiting for the first check",
    );
    if (
      monitor.state === "Error" ||
      monitor.state === "Delayed" ||
      monitor.state === "Offline"
    )
      node(
        panel,
        "p",
        "Monitor checks are overdue or failed. Check the API process before relying on these results.",
        "caution",
      );
    const history = monitor.history || [];
    if (history.length) {
      const hosts = snapshot.sources.filter((s) => s.origin === "host").length;
      const strip = node(panel, "div", "", "strip");
      const cells = node(strip, "div", "", "cells");
      for (const h of [...history].reverse()) {
        const cell = node(
          cells,
          "span",
          "",
          h.failed ? "bad" : h.issues ? "attention" : h.direct ? "ok" : "idle",
        );
        cell.title =
          new Date(h.checked_at).toLocaleString() +
          " · " +
          h.direct +
          " direct · " +
          h.issues +
          " issues";
      }
      node(
        strip,
        "small",
        history.length === 1
          ? "First check"
          : history.length + " recent checks",
      );
      node(
        strip,
        "small",
        analysis.direct +
          " direct · " +
          hosts +
          (hosts === 1 ? " host report" : " host reports"),
      );
    }
  }
  if (!analysis) return;
  const { issues, edges, services } = analysis;
  if (monitor && !analysis.direct)
    node(
      panel,
      "p",
      "No direct MCP server is being polled. Host reports need a new sync from the signed-in agent.",
      "caution",
    );
  const section = node(panel, "div", "", "signals");
  const list = node(section, "section", "", "signal");
  const listTitle = node(list, "div", "", "line");
  node(listTitle, "h2", "Risks and issues");
  node(
    listTitle,
    "span",
    String(issues.length),
    "tag " + (issues.length ? "Partial" : ""),
  );
  if (!issues.length)
    node(
      list,
      "p",
      services
        ? "No issues detected in the reported data."
        : "No service health data available.",
    );
  for (const issue of issues) {
    const row = node(list, "div", "", "finding");
    const title = node(row, "div", "", "line");
    node(title, "b", issue.title);
    node(title, "span", issue.level, "tag " + issue.level);
    node(
      row,
      "small",
      [
        issue.source,
        issue.observed_at && new Date(issue.observed_at).toLocaleString(),
      ]
        .filter(Boolean)
        .join(" · "),
    );
    node(row, "p", issue.evidence);
    if (issue.affected?.length)
      node(
        row,
        "p",
        "Potentially affected callers · " + issue.affected.join(", "),
        "impact",
      );
  }
  const graph = node(section, "section", "", "signal");
  const graphTitle = node(graph, "div", "", "line");
  node(graphTitle, "h2", "Service dependencies");
  node(
    graphTitle,
    "span",
    edges.length + (edges.length === 1 ? " link" : " links"),
    "tag",
  );
  if (!edges.length) {
    node(
      graph,
      "p",
      "No dependency evidence yet. Sync a service inventory with dependencies or a trace service map.",
    );
    return;
  }
  const filter = node(graph, "input");
  filter.type = "search";
  filter.placeholder = "Find a caller or dependency";
  filter.setAttribute("aria-label", "Filter dependencies");
  filter.value = root.host.graphQuery || "";
  const connections = node(graph, "div");
  function draw() {
    connections.replaceChildren();
    root.host.graphQuery = filter.value;
    const matched = edges.filter((e) =>
      [e.caller, e.dependency, e.source, e.scope]
        .join(" ")
        .toLowerCase()
        .includes(filter.value.trim().toLowerCase()),
    );
    if (!matched.length) node(connections, "p", "No matching links.");
    for (const e of matched) {
      const line = node(connections, "div", "", "finding");
      const flow = node(line, "div", "", "flow");
      node(flow, "b", e.caller);
      const arrow = node(flow, "span", "→");
      arrow.setAttribute("aria-label", "depends on");
      node(flow, "b", e.dependency, e.unhealthy ? "impact" : "");
      node(
        line,
        "small",
        [
          e.source,
          e.scope,
          e.evidence,
          e.stale
            ? "Stale"
            : e.unhealthy
              ? "Health issue"
              : !e.resolved
                ? "Target unverified"
                : "",
        ]
          .filter(Boolean)
          .join(" · "),
      );
    }
  }
  filter.oninput = draw;
  draw();
}
