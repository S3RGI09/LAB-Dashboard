const $ = (id) => document.getElementById(id);
const state = { agents: [], selectedId: null, requestTimer: null, refreshing: false };
const labels = { status: "System status", uptime: "Uptime", memory: "Memory", disk: "Disk", processes: "Processes" };

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}
function selectedAgent() { return state.agents.find(agent => agent.id === state.selectedId); }

function renderAgents() {
  const agents = [...state.agents].sort((a, b) => String(a.hostname || a.id).localeCompare(String(b.hostname || b.id)));
  const online = agents.filter(agent => agent.status === "online").length;
  $("total").textContent = agents.length;
  $("online").textContent = online;
  $("offline").textContent = agents.length - online;
  $("agents").innerHTML = agents.length ? agents.map(agent => {
    const active = agent.id === state.selectedId;
    return `<tr class="agent-row ${active ? "selected" : ""}" data-agent-id="${escapeHTML(agent.id)}" tabindex="0" aria-label="Select ${escapeHTML(agent.hostname || agent.id)}">
      <td><span class="device-name">${escapeHTML(agent.hostname || agent.id)}</span><span class="device-id">${escapeHTML(agent.id)}</span></td>
      <td>${escapeHTML(agent.os)} <span class="platform-separator">/</span> ${escapeHTML(agent.arch)}</td>
      <td class="mono">${escapeHTML(agent.remote_addr)}</td>
      <td><span class="status ${agent.status === "online" ? "online" : "offline"}">${escapeHTML(agent.status)}</span></td>
      <td>${escapeHTML(formatTime(agent.last_seen))}</td>
      <td class="row-arrow">›</td>
    </tr>`;
  }).join("") : '<tr><td colspan="6" class="empty">No devices yet. Start an agent to see it here.</td></tr>';
  document.querySelectorAll(".diagnostic").forEach(button => button.disabled = !selectedAgent() || selectedAgent().status !== "online");
  if (state.selectedId && !selectedAgent()) {
    state.selectedId = null;
    $("device-panel").hidden = true;
  }
  renderSelected();
}

function renderSelected() {
  const agent = selectedAgent();
  if (!agent) return;
  $("device-panel").hidden = false;
  $("selected-name").textContent = agent.hostname || agent.id;
  $("selected-meta").textContent = `${agent.os} / ${agent.arch} · ${agent.remote_addr}`;
  $("selected-status").textContent = agent.status;
  $("selected-status").className = `status ${agent.status === "online" ? "online" : "offline"}`;
  document.querySelectorAll(".diagnostic").forEach(button => button.disabled = agent.status !== "online");
}

async function refreshAgents() {
  if (state.refreshing) return;
  state.refreshing = true;
  $("refresh").disabled = true;
  try {
    const [healthResponse, agentsResponse] = await Promise.all([
      fetch("/api/health", { cache: "no-store" }),
      fetch("/api/agents", { cache: "no-store" })
    ]);
    if (!healthResponse.ok || !agentsResponse.ok) throw new Error("API request failed");
    const [health, agents] = await Promise.all([healthResponse.json(), agentsResponse.json()]);
    state.agents = Array.isArray(agents) ? agents : [];
    $("api-state").textContent = `API connected · v${health.version || "?"}`;
    $("api-dot").classList.remove("offline-dot");
    $("updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
    renderAgents();
  } catch {
    $("api-state").textContent = "API unavailable";
    $("api-dot").classList.add("offline-dot");
    $("updated").textContent = "Could not reach the server. Check that LAB is running.";
  } finally {
    state.refreshing = false;
    $("refresh").disabled = false;
  }
}

function selectAgent(id) {
  state.selectedId = id;
  $("diagnostic-output").textContent = "Choose a diagnostic above to get started.";
  $("diagnostic-state").textContent = "Ready";
  renderAgents();
  $("device-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function runDiagnostic(action) {
  const agent = selectedAgent();
  if (!agent || agent.status !== "online") return;
  if (state.requestTimer) clearTimeout(state.requestTimer);
  const output = $("diagnostic-output");
  const status = $("diagnostic-state");
  document.querySelectorAll(".diagnostic").forEach(button => button.disabled = true);
  output.textContent = `Running ${labels[action]}…`;
  status.textContent = "Sending request";
  try {
    const response = await fetch(`/api/agents/${encodeURIComponent(agent.id)}/diagnostics`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action })
    });
    if (!response.ok) {
      const message = await response.text();
      throw new Error(message || `Request failed (${response.status})`);
    }
    const diagnostic = await response.json();
    status.textContent = "Waiting for agent";
    const started = Date.now();
    const poll = async () => {
      try {
        const resultResponse = await fetch(`/api/diagnostics/${encodeURIComponent(diagnostic.id)}`, { cache: "no-store" });
        if (!resultResponse.ok) throw new Error("Could not retrieve diagnostic result");
        const result = await resultResponse.json();
        if (result.status === "complete") {
          output.textContent = result.output || "The agent returned no output.";
          status.textContent = `Completed · ${labels[action]}`;
          return;
        }
        if (Date.now() - started > 30000) {
          status.textContent = "Timed out";
          output.textContent = "No response received within 30 seconds. Check that the agent is still connected.";
          return;
        }
        state.requestTimer = setTimeout(poll, 900);
      } catch (error) {
        status.textContent = "Could not retrieve result";
        output.textContent = error.message;
      }
    };
    await poll();
  } catch (error) {
    status.textContent = "Request failed";
    output.textContent = error.message;
  } finally {
    document.querySelectorAll(".diagnostic").forEach(button => button.disabled = !selectedAgent() || selectedAgent().status !== "online");
  }
}

$("agents").addEventListener("click", event => {
  const row = event.target.closest("[data-agent-id]");
  if (row) selectAgent(row.dataset.agentId);
});
$("agents").addEventListener("keydown", event => {
  const row = event.target.closest("[data-agent-id]");
  if (row && (event.key === "Enter" || event.key === " ")) {
    event.preventDefault();
    selectAgent(row.dataset.agentId);
  }
});
document.querySelectorAll(".diagnostic").forEach(button => button.addEventListener("click", () => runDiagnostic(button.dataset.action)));
$("refresh").addEventListener("click", refreshAgents);
refreshAgents();
setInterval(refreshAgents, 4000);
