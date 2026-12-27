"use strict";

const $ = id => document.getElementById(id);
const POLL_MS = 5000;
const CHECKS = {
  status: "System status", processes: "Top processes", services: "Services", ports: "Listening ports",
  disk: "Disks", memory: "Memory", network: "Network", neighbors: "LAN neighbors", ping: "Ping", traceroute: "Traceroute",
};
const PORTS = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 111: "RPC", 123: "NTP",
  137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
  587: "SMTP", 631: "Printing (IPP)", 993: "IMAPS", 1433: "SQL Server", 1883: "MQTT", 2049: "NFS", 2375: "Docker (no TLS)", 2376: "Docker", 3306: "MySQL",
  3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP alternative", 8443: "HTTPS alternative", 9000: "LAB agents",
  9090: "Prometheus", 9200: "Elasticsearch", 27017: "MongoDB", 32400: "Plex", 39001: "LAB discovery",
};
const state = { agents: [], monitors: [], alerts: [], selected: null, range: "1h", history: null, historyAt: 0, refreshing: false, run: 0, editing: null };

/* ---- DOM and formatting ---- */

// All text goes through text nodes, so data from devices can never become markup.
function fill(el, props, children) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(Infinity).filter(c => c != null && c !== false));
  return el;
}
const h = (tag, props, ...children) => fill(document.createElement(tag), props, children);
const svg = (tag, props, ...children) => fill(document.createElementNS("http://www.w3.org/2000/svg", tag), props, children);

const pad = n => String(n).padStart(2, "0");
const clock = ts => { const d = new Date(ts); return pad(d.getHours()) + ":" + pad(d.getMinutes()); };
const dateTime = ts => new Date(ts).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const percent = v => v == null ? "—" : v.toFixed(v > 0 && v < 10 ? 1 : 0) + "%";
const uptimePercent = v => v == null ? "—" : (v === 100 ? "100" : (Math.floor(v * 100) / 100).toFixed(2)) + "%";
function duration(s) {
  if (s < 60) return Math.max(0, Math.round(s)) + " s";
  if (s < 3600) return Math.floor(s / 60) + " min";
  if (s < 86400) return Math.floor(s / 3600) + " h " + Math.floor(s % 3600 / 60) + " min";
  return Math.floor(s / 86400) + " d " + Math.floor(s % 86400 / 3600) + " h";
}
const ms = v => v < .1 ? "< 0.1 ms" : v.toFixed(1) + " ms";
const ago = ts => duration((Date.now() - ts) / 1000) + " ago";
function rate(v) {
  if (v == null) return "—";
  const units = ["B/s", "KiB/s", "MiB/s", "GiB/s"];
  let i = 0;
  while (v >= 1024 && i < 3) { v /= 1024; i++; }
  return v.toFixed(i && v < 100 ? 1 : 0) + " " + units[i];
}
const ratio = (used, total) => total ? used / total * 100 : 0;
const label = a => a.alias || a.hostname || a.id;
const selected = () => state.agents.find(a => a.id === state.selected);
const badge = (kind, text) => h("span", { class: "status " + kind }, text);

async function api(path, method = "GET", body) {
  const options = { method, cache: "no-store", signal: AbortSignal.timeout(20000) };
  if (method !== "GET") {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body ?? {});
  }
  let res;
  try { res = await fetch("/api/" + path, options); }
  catch { throw new Error("The server is not reachable."); }
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error(data?.error || "The server answered HTTP " + res.status + ".");
  return data;
}

/* ---- overview ---- */

function meter(value, warn, bad) {
  const kind = value >= bad ? "bad" : value >= warn ? "warn" : "";
  return h("div", { class: "meter " + kind },
    svg("svg", { viewBox: "0 0 64 6", preserveAspectRatio: "none", "aria-hidden": "true" },
      svg("rect", { class: "track", width: 64, height: 6 }), svg("rect", { class: "fill", width: Math.min(64, value * .64), height: 6 })),
    percent(value));
}

function deviceRow(a) {
  const m = a.metrics, online = a.status === "online";
  const disk = m?.disks?.length ? m.disks.reduce((x, y) => ratio(y.used, y.total) > ratio(x.used, x.total) ? y : x) : null;
  const cell = content => h("td", { class: online ? null : "stale" }, content ?? "—");
  return h("tr", { class: "agent-row" + (a.id === state.selected ? " selected" : ""), tabindex: 0, "data-id": a.id, "aria-label": "Show " + label(a) },
    h("td", null, h("strong", null, label(a)), h("small", null, a.alias ? a.hostname : a.os + " " + a.arch, a.alerts ? "" : " · alerts off")),
    h("td", null, badge(online ? "good" : "bad", online ? "Online" : "Offline"), online ? null : h("div", { class: "muted" }, ago(a.last_seen))),
    cell(m && meter(m.cpu, 75, 90)),
    cell(m && meter(ratio(m.mem_used, m.mem_total), 80, 90)),
    cell(disk && [meter(ratio(disk.used, disk.total), 80, 90), disk.mount === "/" ? null : h("small", null, disk.mount)]),
    cell(m && online ? duration(m.uptime) : null),
    h("td", null, a.remote_addr));
}

function replaceRows(el, rows) {
  // Rows are rebuilt on every poll; keep keyboard focus where it was.
  const key = el.contains(document.activeElement) ? document.activeElement.dataset.id : null;
  el.replaceChildren(...rows);
  if (key) [...el.querySelectorAll("[data-id]")].find(x => x.dataset.id === key)?.focus({ preventScroll: true });
}

function renderDevices() {
  const q = $("agent-search").value.trim().toLowerCase();
  const list = state.agents.filter(a => [a.alias, a.hostname, a.id, a.os, a.arch, a.remote_addr, a.status, a.notes].some(v => (v || "").toLowerCase().includes(q)));
  const empty = state.agents.length ? "No devices match the filter." : "No devices yet. Start an agent with the same secret and it will appear here.";
  replaceRows($("agents"), list.length ? list.map(deviceRow) : [h("tr", null, h("td", { colspan: 7, class: "empty" }, empty))]);
}

function alertRow(a) {
  const open = a.closed_at == null, kind = !open || a.severity === "info" ? "" : a.severity === "critical" ? "bad" : "warn";
  const status = a.severity === "info" ? "Info" : !open ? "Resolved" : a.severity === "critical" ? "Critical" : "Warning";
  const when = open ? "for " + duration((Date.now() - a.opened_at) / 1000) : dateTime(a.opened_at) + (a.closed_at > a.opened_at ? " · lasted " + duration((a.closed_at - a.opened_at) / 1000) : "");
  return h("li", null, badge(kind, status), h("span", { class: "text" }, h("strong", null, a.subject), " — ", a.message), h("time", null, when));
}

function monitorRow(m) {
  const kind = { up: "good", down: "bad" }[m.status] || "";
  const beats = svg("svg", { class: "beats", viewBox: "0 0 239 24", preserveAspectRatio: "none", role: "img", "aria-label": m.recent.filter(c => c.ok).length + " of the last " + m.recent.length + " checks succeeded" });
  for (let i = 0; i < 40; i++) {
    const c = m.recent[i - (40 - m.recent.length)];
    beats.append(svg("rect", { x: i * 6, y: 0, width: 4, height: 24, rx: 1.5, class: c ? (c.ok ? "good" : "bad") : null },
      c ? svg("title", null, dateTime(c.ts) + " · " + (c.ok ? ms(c.latency_ms) : c.error)) : null));
  }
  return h("li", null,
    badge(kind, m.status[0].toUpperCase() + m.status.slice(1)),
    h("div", { class: "name" }, h("strong", null, m.name), m.name === m.target ? null : h("small", null, m.target), m.status === "down" ? h("small", { class: "bad" }, m.last.error) : null),
    beats,
    h("div", { class: "numbers" }, h("span", null, m.last?.ok ? ms(m.last.latency_ms) : "—"),
      h("small", null, "24 h " + uptimePercent(m.uptime_24h) + " · 7 d " + uptimePercent(m.uptime_7d))),
    h("button", { class: "button", type: "button", "data-id": "m" + m.id, "aria-label": "Edit " + m.name, onclick: () => openMonitor(m) }, "Edit"));
}

function render() {
  const online = state.agents.filter(a => a.status === "online").length;
  const active = state.monitors.filter(m => m.enabled), up = active.filter(m => m.status === "up").length;
  const open = state.alerts.filter(a => a.closed_at == null);
  $("stat-devices").replaceChildren(String(online), h("small", null, " / " + state.agents.length));
  $("stat-checks").replaceChildren(String(up), h("small", null, " / " + active.length));
  $("stat-alerts").textContent = open.length;
  $("stat-alerts").className = open.length ? "bad" : "";
  document.title = (open.length ? "(" + open.length + ") " : "") + "LAB Control Center";
  $("open-alerts-panel").hidden = !open.length;
  $("open-alerts").replaceChildren(...open.map(alertRow));
  const past = state.alerts.filter(a => a.closed_at != null).slice(0, 15);
  $("alert-history").replaceChildren(...(past.length ? past.map(alertRow) : [h("li", { class: "muted" }, "No past alerts.")]));
  replaceRows($("monitors"), state.monitors.length ? state.monitors.map(monitorRow) : [h("li", { class: "empty" }, "Nothing is being checked yet. Add your router or a website to start.")]);
  renderDevices();
  renderDevice();
}

async function refresh() {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const [health, agents, monitors, alerts] = await Promise.all([api("health"), api("agents"), api("monitors"), api("alerts")]);
    Object.assign(state, { agents, monitors, alerts });
    $("version").textContent = "v" + health.version;
    $("api-state").textContent = "Live";
    $("api-dot").className = "dot good";
    $("updated").textContent = "Updated " + new Date().toLocaleTimeString();
    render();
    if (state.selected && Date.now() - state.historyAt > (state.range === "1h" ? 9000 : 60000)) loadHistory();
  } catch (e) {
    $("api-state").textContent = e.message + " Retrying…";
    $("api-dot").className = "dot bad";
  } finally { state.refreshing = false; }
}

/* ---- device detail ---- */

function renderDevice() {
  const a = selected();
  $("device-panel").hidden = !a;
  if (!a) { state.selected = null; return; }
  const m = a.metrics, online = a.status === "online";
  $("device-name").textContent = label(a);
  $("device-meta").textContent = [a.hostname, a.os + " " + a.arch, a.remote_addr, m && m.cores + " cores, load " + m.load1.toFixed(2), m?.temp != null && m.temp.toFixed(0) + " °C", "agent " + (a.agent_version || "unknown")].filter(Boolean).join(" · ");
  $("device-notes").textContent = a.notes;
  $("device-notes").hidden = !a.notes;
  for (const b of document.querySelectorAll("#diagnostic-actions button, #target-form button")) b.disabled = !online;
}

function selectDevice(id) {
  if (state.selected !== id) {
    state.selected = id;
    state.history = null;
    state.run++;
    $("output").hidden = true;
    $("diagnostic-history").replaceChildren();
    $("charts").replaceChildren();
    $("data-table-body").replaceChildren();
    loadHistory();
    loadDiagnostics();
  }
  renderDevices();
  renderDevice();
  $("device-panel").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadHistory() {
  const id = state.selected, range = state.range;
  state.historyAt = Date.now();
  for (const b of $("ranges").children) b.setAttribute("aria-pressed", b.dataset.range === range);
  if (state.history?.range !== range) $("charts").classList.add("loading");
  try {
    const data = await api("agents/" + encodeURIComponent(id) + "/history?range=" + range);
    if (id !== state.selected || range !== state.range) return; // a newer request replaced this one
    state.history = { ...data, range };
    drawCharts();
  } catch (e) {
    if (id === state.selected && !state.history) $("charts").replaceChildren(h("p", { class: "muted" }, e.message));
  } finally { if (range === state.range) $("charts").classList.remove("loading"); }
}

function drawCharts() {
  const d = state.history;
  if (!d || $("charts").querySelector("[data-hover]")) return; // do not redraw under the pointer
  if (!d.points.length) { $("charts").replaceChildren(h("p", { class: "muted" }, "No data was recorded in this period.")); $("data-table-body").replaceChildren(); return; }
  const list = [
    { title: "CPU", max: 100, format: percent, series: [["CPU", p => p.cpu]] },
    { title: "Memory", max: 100, format: percent, series: [["Memory", p => p.mem]] },
    { title: "System disk", max: 100, format: percent, series: [["Disk", p => p.disk]] },
    { title: "Network", format: rate, series: [["Received", p => p.rx], ["Sent", p => p.tx]] },
  ];
  if (d.points.some(p => p.temp != null)) list.push({ title: "Temperature", max: 100, format: v => v == null ? "—" : v.toFixed(0) + " °C", series: [["Temperature", p => p.temp]] });
  $("charts").replaceChildren(...list.map(() => h("article", { class: "chart" })));
  list.forEach((c, i) => drawChart($("charts").children[i], c, d));
  if ($("data-table").open) drawTable();
}

// Rounds up to 1, 2 or 5 times a power of 1024-based units for tidy axes.
function niceMax(v) {
  let unit = 1024;
  while (v >= unit * 1024) unit *= 1024;
  const x = Math.max(v / unit, .01), p = 10 ** Math.floor(Math.log10(x));
  return unit * p * [1, 2, 5, 10].find(k => k * p >= x);
}

const lineKey = i => svg("svg", { viewBox: "0 0 14 2", "aria-hidden": "true" }, svg("line", { x1: 0, x2: 14, y1: 1, y2: 1, class: "s" + (i + 1) }));

function drawChart(el, c, d) {
  const W = Math.max(200, el.clientWidth - 28), H = 130, L = c.max ? 46 : 66, R = 6, T = 8, B = 20;
  const pts = d.points, max = c.max || niceMax(Math.max(...pts.flatMap(p => c.series.map(s => s[1](p) ?? 0))));
  const x = ts => L + (W - L - R) * Math.min(1, Math.max(0, (ts - d.from) / (d.to - d.from)));
  const y = v => T + (H - T - B) * (1 - Math.min(1, v / max));
  const latest = get => { for (let i = pts.length - 1; i >= 0; i--) if (get(pts[i]) != null) return get(pts[i]); return null; };
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: "img", "aria-label": c.title + ", latest: " + c.series.map(s => s[0] + " " + c.format(latest(s[1]))).join(", ") + ". Use the arrow keys to read values." });
  for (const f of [0, .5, 1]) root.append(svg("line", { class: "grid", x1: L, x2: W - R, y1: y(max * f), y2: y(max * f) }), svg("text", { x: L - 6, y: y(max * f) + 4, "text-anchor": "end" }, c.format(max * f)));
  const long = d.to - d.from > 86400000;
  [[0, "start"], [.5, "middle"], [1, "end"]].forEach(([f, anchor]) => {
    const ts = d.from + (d.to - d.from) * f;
    root.append(svg("text", { x: L + (W - L - R) * f, y: H - 4, "text-anchor": anchor }, long ? new Date(ts).toLocaleDateString([], { day: "numeric", month: "short" }) : clock(ts)));
  });
  c.series.forEach(([, get], i) => {
    // Break the line where the device was not reporting.
    const runs = [];
    let prev = null;
    for (const p of pts) {
      const v = get(p);
      if (v == null) { prev = null; continue; }
      if (prev == null || p.ts - prev > Math.max(d.bucket_ms * 2.5, 45000)) runs.push([]);
      runs[runs.length - 1].push([x(p.ts).toFixed(1), y(v).toFixed(1)]);
      prev = p.ts;
    }
    root.append(svg("path", { class: "line s" + (i + 1), d: runs.map(r => "M" + r.map(q => q.join(" ")).join("L")).join("") }));
    for (const r of runs) if (r.length === 1) root.append(svg("circle", { class: "s" + (i + 1), cx: r[0][0], cy: r[0][1], r: 4 }));
  });
  const cross = svg("g", { visibility: "hidden" }, svg("line", { class: "crosshair", y1: T, y2: H - B }), c.series.map((_, i) => svg("circle", { r: 4, class: "s" + (i + 1) })));
  const tip = h("div", { class: "tooltip", hidden: true });
  root.append(cross);
  let index = pts.length - 1;
  const show = i => {
    index = Math.min(pts.length - 1, Math.max(0, i));
    const p = pts[index], px = x(p.ts);
    el.dataset.hover = "1";
    cross.setAttribute("visibility", "visible");
    cross.firstChild.setAttribute("x1", px);
    cross.firstChild.setAttribute("x2", px);
    c.series.forEach(([, get], k) => {
      const dot = cross.children[k + 1], v = get(p);
      dot.setAttribute("visibility", v == null ? "hidden" : "inherit");
      dot.setAttribute("cx", px);
      dot.setAttribute("cy", y(v ?? 0));
    });
    tip.replaceChildren(h("div", null, dateTime(p.ts)), ...c.series.map(([name, get], k) => h("div", null, c.series.length > 1 ? h("span", { class: "key" }, lineKey(k)) : null, h("strong", null, c.format(get(p))), " " + name)),
      ...(c.title === "CPU" && d.bucket_ms > 10000 ? [h("div", null, h("strong", null, percent(p.cpu_peak)), " Peak")] : []));
    tip.hidden = false;
    tip.style.left = Math.min(el.clientWidth - tip.offsetWidth - 6, Math.max(6, px + 26 + tip.offsetWidth > el.clientWidth ? px - tip.offsetWidth : px + 26)) + "px";
  };
  const hide = () => { delete el.dataset.hover; cross.setAttribute("visibility", "hidden"); tip.hidden = true; };
  root.addEventListener("pointermove", e => {
    const box = root.getBoundingClientRect(), ts = d.from + ((e.clientX - box.left) / box.width * W - L) / (W - L - R) * (d.to - d.from);
    let best = 0;
    pts.forEach((p, i) => { if (Math.abs(p.ts - ts) < Math.abs(pts[best].ts - ts)) best = i; });
    show(best);
  });
  root.addEventListener("pointerleave", hide);
  root.addEventListener("blur", hide);
  root.addEventListener("keydown", e => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    show(tip.hidden ? index : index + (e.key === "ArrowLeft" ? -1 : 1));
  });
  el.append(h("header", null, h("h4", null, c.title),
    c.series.length > 1 ? h("span", null, c.series.map(([name, get], i) => h("span", { class: "key" }, lineKey(i), name + " " + c.format(latest(get))))) : h("strong", null, c.format(latest(c.series[0][1])))), root, tip);
}

function drawTable() {
  const pts = state.history?.points || [];
  $("data-table-body").replaceChildren(h("table", null,
    h("thead", null, h("tr", null, ["Time", "CPU", "CPU peak", "Memory", "System disk", "Received", "Sent", "Temperature"].map(t => h("th", null, t)))),
    h("tbody", null, pts.slice().reverse().map(p => h("tr", null, [new Date(p.ts).toLocaleString(), percent(p.cpu), percent(p.cpu_peak), percent(p.mem), percent(p.disk), rate(p.rx), rate(p.tx), p.temp == null ? "—" : p.temp.toFixed(0) + " °C"].map(t => h("td", null, t)))))));
}

/* ---- diagnostics ---- */

const table = (heads, rows) => h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, heads.map(t => h("th", null, t)))), h("tbody", null, rows.map(r => h("tr", null, r.map(c => h("td", null, c)))))));
const facts = list => h("div", { class: "facts" }, list.map(([name, value]) => h("div", null, name, h("strong", null, value))));

function renderPorts(lines) {
  const seen = new Map();
  for (const line of lines) {
    const m = line.match(/^(TCP|UDP) port (\d+) (LOCAL|NETWORK)$/);
    if (!m) continue;
    const key = m[1] + m[2], old = seen.get(key);
    seen.set(key, { proto: m[1], port: +m[2], open: m[3] === "NETWORK" || !!old?.open });
  }
  const rows = [...seen.values()].sort((a, b) => b.open - a.open || a.port - b.port);
  if (!rows.length) return h("p", { class: "muted" }, "Nothing is listening.");
  return [facts([["Reachable from the network", rows.filter(r => r.open).length], ["Only this device", rows.filter(r => !r.open).length]]),
    table(["Port", "Protocol", "Usual service", "Listens on"], rows.map(r => [String(r.port), r.proto, PORTS[r.port] || "—", r.open ? badge("warn", "Network") : badge("", "This device only")]))];
}

function renderPing(lines) {
  const text = lines.join("\n");
  const sum = text.match(/(\d+) packets transmitted, (\d+) received.*?([\d.]+)% packet loss/);
  const rtt = text.match(/= ([\d.]+)\/([\d.]+)\/([\d.]+)\/([\d.]+) ms/);
  if (!sum) return null;
  const got = +sum[2], all = +sum[1];
  return [h("p", null, badge(got === all ? "good" : got ? "warn" : "bad", got === all ? "Reachable" : got ? "Losing packets" : "No reply"), " ", lines[0].replace(/^TARGET\s+/, "")),
    h("br"), facts([["Received", got + " of " + all], ["Average", rtt ? rtt[2] + " ms" : "—"], ["Fastest", rtt ? rtt[1] + " ms" : "—"], ["Slowest", rtt ? rtt[3] + " ms" : "—"], ["Variation", rtt ? rtt[4] + " ms" : "—"]])];
}

function renderTrace(lines) {
  const target = lines[0].match(/\(([\d.]+)\)/)?.[1];
  const hops = lines.map(l => l.match(/^(\d+)\s+(?:(\*)|(\S+)\s+([\d.]+) ms)/)).filter(Boolean);
  if (!hops.length) return null;
  const reached = hops.some(m => m[3] === target);
  return [h("p", null, badge(reached ? "good" : "warn", reached ? "Destination reached" : "Destination did not answer within 12 hops"), " ", lines[0].replace(/^TARGET\s+/, "")), h("br"),
    table(["Hop", "Address", "Time"], hops.map(m => [m[1], m[3] || "No response", m[4] ? m[4] + " ms" : "—"]))];
}

function renderLines(lines) {
  const cells = l => l.split(/\s{2,}/);
  const width = Math.max(...lines.map(l => cells(l).length), 1);
  return h("div", { class: "table-wrap" }, h("table", null, h("tbody", null, lines.map(l => {
    const c = cells(l);
    return h("tr", null, Array.from({ length: width }, (_, i) => h("td", null, c[i] === "FAILED" ? badge("bad", "Failed") : c[i] ?? "")));
  }))));
}

function showResult(d) {
  const lines = d.output.split("\n").map(l => l.trim()).filter(Boolean);
  const failed = d.status === "failed", busy = d.status === "queued" || d.status === "running";
  $("output").hidden = false;
  $("output-title").textContent = CHECKS[d.action] || d.action;
  $("output-state").textContent = busy ? "Running…" : (failed ? "Failed · " : "") + dateTime(d.completed_at ?? d.created_at);
  $("output-state").className = failed ? "bad" : "";
  let body = null;
  if (busy) body = h("p", { class: "muted" }, d.action === "traceroute" ? "This can take up to 15 seconds." : "Waiting for the device…");
  else if (failed) body = h("pre", null, d.output);
  else if (d.action === "ports") body = renderPorts(lines);
  else if (d.action === "ping") body = renderPing(lines);
  else if (d.action === "traceroute") body = renderTrace(lines);
  else if (lines.length) body = renderLines(lines);
  $("output-body").replaceChildren(...[body ?? h("pre", null, d.output || "No data was returned.")].flat());
}

async function runDiagnostic(action) {
  const a = selected(), run = ++state.run;
  if (!a) return;
  const target = $("network-target").value.trim();
  showResult({ action, status: "queued", output: "" });
  $("output").scrollIntoView({ behavior: "smooth", block: "nearest" });
  try {
    let d = await api("agents/" + encodeURIComponent(a.id) + "/diagnostics", "POST", { action, target });
    while (d.status === "queued" || d.status === "running") {
      await new Promise(r => setTimeout(r, 400));
      if (run !== state.run) return; // another check or device was opened
      d = await api("diagnostics/" + d.id);
    }
    if (run === state.run) showResult(d);
  } catch (e) {
    if (run === state.run) showResult({ action, status: "failed", output: e.message, created_at: Date.now() });
  }
  loadDiagnostics();
}

async function loadDiagnostics() {
  const id = state.selected;
  if (!id) return;
  const list = await api("agents/" + encodeURIComponent(id) + "/diagnostics").catch(() => null);
  if (!list || id !== state.selected) return;
  $("diagnostic-history").replaceChildren(...(list.length ? list.map(d => h("li", null,
    h("button", { type: "button", onclick: () => { state.run++; showResult(d); $("output").scrollIntoView({ behavior: "smooth", block: "nearest" }); } }, (CHECKS[d.action] || d.action) + (d.target ? " " + d.target : "")),
    d.status === "failed" ? badge("bad", "Failed") : null, h("time", null, dateTime(d.created_at)))) : [h("li", { class: "muted" }, "No checks have been run on this device.")]));
}

/* ---- dialogs ---- */

const formError = (form, text, good) => { const p = form.querySelector(".form-error"); p.textContent = text; p.classList.toggle("good", !!good); };

// Runs a save, keeping the dialog open and explaining the problem if it fails.
async function submit(form, work, keepOpen) {
  const buttons = [...form.querySelectorAll("button")].filter(b => !b.disabled);
  formError(form, "");
  buttons.forEach(b => { b.disabled = true; });
  try {
    const message = await work();
    if (keepOpen) formError(form, message, true);
    else form.closest("dialog").close();
    refresh();
  } catch (e) { formError(form, e.message); }
  finally { buttons.forEach(b => { b.disabled = false; }); }
}

const TARGETS = { http: "https://192.168.1.10:8006", tcp: "192.168.1.10:22", ping: "192.168.1.1" };
function syncMonitorForm() {
  const f = $("monitor-form").elements;
  f.target.placeholder = TARGETS[f.kind.value];
  $("insecure-row").hidden = f.kind.value !== "http";
}
function openMonitor(m) {
  const f = $("monitor-form");
  f.reset();
  formError(f, "");
  state.editing = m?.id ?? null;
  $("monitor-dialog-title").textContent = m ? "Edit check" : "Add check";
  f.querySelector("[data-delete]").hidden = !m;
  // f.elements, because form.target and form.name are also built-in properties.
  if (m) for (const k of ["kind", "target", "name", "interval_s"]) f.elements[k].value = m[k];
  if (m) for (const k of ["insecure", "enabled"]) f.elements[k].checked = m[k];
  syncMonitorForm();
  $("monitor-dialog").showModal();
}

function openDevice() {
  const a = selected(), f = $("device-form");
  if (!a) return;
  formError(f, "");
  f.elements.alias.value = a.alias;
  f.elements.alias.placeholder = a.hostname;
  f.elements.notes.value = a.notes;
  f.elements.alerts.checked = a.alerts;
  const del = f.querySelector("[data-delete]");
  del.disabled = a.status === "online";
  del.title = del.disabled ? "Stop the agent on this device first" : "";
  state.editing = a.id;
  $("device-dialog").showModal();
}

async function openSettings() {
  const f = $("settings-form");
  formError(f, "");
  try {
    const { settings, delivery_error } = await api("settings");
    for (const [k, v] of Object.entries(settings)) f.elements[k].value = v;
    if (delivery_error) formError(f, "The last notification could not be delivered: " + delivery_error);
  } catch (e) { formError(f, e.message); }
  $("settings-dialog").showModal();
}
function saveSettings() {
  const f = $("settings-form"), out = { webhook_url: f.elements.webhook_url.value, webhook_format: f.elements.webhook_format.value };
  for (const k of ["offline_sec", "cpu_pct", "mem_pct", "sustain_min", "disk_pct", "temp_c", "cert_days"]) out[k] = Number(f.elements[k].value);
  return api("settings", "PUT", out);
}

/* ---- events ---- */

for (const [action, name] of Object.entries(CHECKS)) {
  if (action !== "ping" && action !== "traceroute") $("diagnostic-actions").append(h("button", { class: "button", type: "button", onclick: () => runDiagnostic(action) }, name));
}
$("agents").addEventListener("click", e => { const row = e.target.closest("[data-id]"); if (row) selectDevice(row.dataset.id); });
$("agents").addEventListener("keydown", e => {
  const row = e.target.closest("[data-id]");
  if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); selectDevice(row.dataset.id); }
});
$("agent-search").addEventListener("input", renderDevices);
$("ranges").addEventListener("click", e => { if (e.target.dataset.range) { state.range = e.target.dataset.range; loadHistory(); } });
$("data-table").addEventListener("toggle", () => { if ($("data-table").open) drawTable(); });
$("target-form").addEventListener("submit", e => { e.preventDefault(); runDiagnostic(e.submitter?.value || "ping"); });
$("edit-device").addEventListener("click", openDevice);
$("close-device").addEventListener("click", () => { state.selected = null; state.run++; render(); });
$("add-monitor").addEventListener("click", () => openMonitor(null));
$("open-settings").addEventListener("click", openSettings);
for (const b of document.querySelectorAll("[data-cancel]")) b.addEventListener("click", () => b.closest("dialog").close());

$("monitor-form").elements.kind.addEventListener("change", syncMonitorForm);
$("monitor-form").addEventListener("submit", e => {
  e.preventDefault();
  const f = e.target.elements, id = state.editing;
  const body = { kind: f.kind.value, target: f.target.value, name: f.name.value, interval_s: Number(f.interval_s.value), insecure: f.kind.value === "http" && f.insecure.checked, enabled: f.enabled.checked };
  submit(e.target, () => id ? api("monitors/" + id, "PUT", body) : api("monitors", "POST", body));
});
$("monitor-form").querySelector("[data-delete]").addEventListener("click", () => {
  if (confirm("Delete this check and its history?")) submit($("monitor-form"), () => api("monitors/" + state.editing, "DELETE"));
});
$("device-form").addEventListener("submit", e => {
  e.preventDefault();
  const f = e.target.elements, body = { alias: f.alias.value.trim(), notes: f.notes.value.trim(), alerts: f.alerts.checked };
  submit(e.target, () => api("agents/" + encodeURIComponent(state.editing), "PATCH", body));
});
$("device-form").querySelector("[data-delete]").addEventListener("click", () => {
  if (confirm("Remove this device and all its history?")) submit($("device-form"), () => api("agents/" + encodeURIComponent(state.editing), "DELETE"));
});
$("settings-form").addEventListener("submit", e => { e.preventDefault(); submit(e.target, saveSettings); });
$("test-notification").addEventListener("click", () => {
  const f = $("settings-form");
  if (f.reportValidity()) submit(f, async () => { await saveSettings(); await api("settings/test", "POST"); return "Test notification sent."; }, true);
});
let resizeTimer;
window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(drawCharts, 150); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, POLL_MS);
