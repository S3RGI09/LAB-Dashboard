const $ = (id) => document.getElementById(id);
function escapeHTML(value) { return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]); }
function formatTime(value) { if (!value) return "—"; const d = new Date(value); return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(); }

async function refreshAgents() {
  const button = $("refresh");
  button.disabled = true;
  try {
    const [healthResponse, agentsResponse] = await Promise.all([
      fetch("/api/health", { cache: "no-store" }),
      fetch("/api/agents", { cache: "no-store" })
    ]);
    if (!healthResponse.ok || !agentsResponse.ok) throw new Error("API request failed");
    const health = await healthResponse.json();
    const agents = await agentsResponse.json();
    $("api-state").textContent = `API connected · v${escapeHTML(health.version || "?")}`;
    const online = agents.filter(a => a.status === "online").length;
    $("total").textContent = agents.length;
    $("online").textContent = online;
    $("offline").textContent = agents.length - online;
    agents.sort((a, b) => String(a.id).localeCompare(String(b.id)));
    $("agents").innerHTML = agents.length
      ? agents.map(a => `<tr><td class="agent-id">${escapeHTML(a.id)}</td><td>${escapeHTML(a.hostname)}</td><td>${escapeHTML(a.os)} / ${escapeHTML(a.arch)}</td><td>${escapeHTML(a.remote_addr)}</td><td><span class="status ${a.status === "online" ? "online" : "offline"}">${escapeHTML(a.status)}</span></td><td>${escapeHTML(formatTime(a.last_seen))}</td></tr>`).join("")
      : '<tr><td colspan="6" class="empty">No agents registered yet. Start an agent on a VM.</td></tr>';
    $("updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    $("api-state").textContent = "API unavailable";
    $("updated").textContent = "Update failed";
    $("agents").innerHTML = '<tr><td colspan="6" class="empty">Cannot reach the API. Check the Go server.</td></tr>';
  } finally {
    button.disabled = false;
  }
}

$("refresh").addEventListener("click", refreshAgents);
refreshAgents();
setInterval(refreshAgents, 3000);
