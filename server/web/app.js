const $ = id => document.getElementById(id);
const state = { agents: [], selectedId: null, requestTimer: null, refreshing: false, onlineHistory: [], diagnostics: [], metrics: [], metricsLoading: false };
const labels = { status:"System status", uptime:"Uptime", memory:"Memory", disk:"Disk", processes:"Processes", ports:"Port scan", services:"Services", network:"Network interfaces", neighbors:"LAN neighbors", ping:"Ping", traceroute:"Traceroute" };
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function time(v){if(!v)return "—";const d=new Date(v);return Number.isNaN(d.getTime())?"—":d.toLocaleString();}
function selected(){return state.agents.find(a=>a.id===state.selectedId);}
function charts(){
 const total=state.agents.length,online=state.agents.filter(a=>a.status==="online").length,offline=total-online,pct=total?Math.round(online/total*100):0;
 $("health-percent").textContent=total?pct+"%":"—";$("legend-online").textContent=online;$("legend-offline").textContent=offline;$("health-donut").style.setProperty("--health",pct+"%");
 const vals=state.onlineHistory,max=Math.max(1,...vals.map(v=>v.count)),w=520,h=132,p=10;
 const pts=vals.map((v,i)=>[p+(w-2*p)*(vals.length<2?1:i/(vals.length-1)),h-p-(v.count/max)*(h-2*p)]);
 const line=pts.map(v=>v.join(",")).join(" ");
 if(pts.length>1){
  const area=p+","+ (h-p)+" "+line+" "+pts[pts.length-1][0]+","+(h-p);
  $("activity-chart").innerHTML='<svg viewBox="0 0 '+w+' '+h+'" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="chart-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#6da4ff" stop-opacity=".28"/><stop offset="1" stop-color="#6da4ff" stop-opacity="0"/></linearGradient></defs><polygon points="'+area+'" fill="url(#chart-fill)"/><polyline points="'+line+'" fill="none" stroke="#82b2ff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
 }else{$("activity-chart").innerHTML='<div class="chart-empty">Collecting activity data…</div>';}
}
function fmtRate(v){if(v<1024)return v.toFixed(0)+" B/s";if(v<1048576)return (v/1024).toFixed(1)+" KB/s";return (v/1048576).toFixed(2)+" MB/s";}
function drawMetric(id,values){const el=$(id);if(!values.length){el.innerHTML='<span class="chart-empty">Collecting data…</span>';return;}const w=240,h=48,p=3,min=Math.min(...values),max=Math.max(...values),span=max-min||1;const points=values.map((v,i)=>(p+(w-2*p)*(values.length<2?1:i/(values.length-1))).toFixed(1)+","+(h-p-(v-min)/span*(h-2*p)).toFixed(1)).join(" ");el.innerHTML='<svg viewBox="0 0 '+w+' '+h+'" preserveAspectRatio="none" aria-hidden="true"><polyline points="'+points+'" fill="none" stroke="#82b2ff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';}
async function loadMetrics(){
 const a=selected();if(!a||a.status!=="online"){state.metrics=[];$("metrics-updated").textContent="Device offline";return;}
 if(state.metricsLoading)return;state.metricsLoading=true;
 try{const response=await fetch("/api/metrics?agent_id="+encodeURIComponent(a.id)+"&limit=60",{cache:"no-store"});if(!response.ok)throw Error("Metrics unavailable");const data=await response.json();state.metrics=Array.isArray(data)?data:[];const last=state.metrics[state.metrics.length-1];if(!last){$("metrics-updated").textContent="Waiting for telemetry samples…";return;}
  const memPct=last.mem_total_mb?last.mem_used_mb/last.mem_total_mb*100:0,diskPct=last.disk_total_gb?last.disk_used_gb/last.disk_total_gb*100:0;
  $("metric-cpu").textContent=last.cpu_percent.toFixed(1)+"%";$("metric-memory").textContent=memPct.toFixed(1)+"%";$("metric-disk").textContent=diskPct.toFixed(1)+"%";
  $("metric-network").textContent=fmtRate(last.rx_bytes_sec+last.tx_bytes_sec);$("metric-network-detail").textContent="↓ "+fmtRate(last.rx_bytes_sec)+"  ↑ "+fmtRate(last.tx_bytes_sec);
  drawMetric("chart-cpu",state.metrics.map(x=>x.cpu_percent));drawMetric("chart-memory",state.metrics.map(x=>x.mem_total_mb?x.mem_used_mb/x.mem_total_mb*100:0));drawMetric("chart-disk",state.metrics.map(x=>x.disk_total_gb?x.disk_used_gb/x.disk_total_gb*100:0));drawMetric("chart-network",state.metrics.map(x=>x.rx_bytes_sec+x.tx_bytes_sec));
  $("metrics-updated").textContent="Sampled "+new Date(last.timestamp).toLocaleTimeString();
 }catch{$("metrics-updated").textContent="Telemetry not available yet";}finally{state.metricsLoading=false;}
}
const wellKnownPorts={20:"FTP-DATA",21:"FTP",22:"SSH",23:"TELNET",25:"SMTP",53:"DNS",67:"DHCP",68:"DHCP",69:"TFTP",80:"HTTP",110:"POP3",111:"RPCBIND",123:"NTP",135:"MS-RPC",137:"NETBIOS-NS",138:"NETBIOS-DGM",139:"NETBIOS-SSN",143:"IMAP",161:"SNMP",162:"SNMP-TRAP",179:"BGP",389:"LDAP",443:"HTTPS",445:"SMB",465:"SMTPS",514:"SYSLOG",587:"SMTP-SUBMISSION",631:"IPP",636:"LDAPS",993:"IMAPS",995:"POP3S",1433:"MS-SQL",1521:"ORACLE",2049:"NFS",2375:"DOCKER",2376:"DOCKER-TLS",3000:"DEV-HTTP",3306:"MYSQL",3389:"RDP",5432:"POSTGRESQL",5900:"VNC",6379:"REDIS",8000:"HTTP-ALT",8080:"HTTP-ALT",8443:"HTTPS-ALT",9000:"LAB/TCP",9090:"PROMETHEUS",9200:"ELASTICSEARCH",27017:"MONGODB"};
function renderDiagnostic(action,output){
 const panel=$("diagnostic-output");
 const lines=String(output||"").split(/\\r?\\n/).map(x=>x.trim()).filter(Boolean);
 const heading=labels[action]||"Diagnostic";
 const rows=lines.map((line,i)=>{
  const parts=line.split(/\\s{2,}/);
  const primary=parts.shift()||line;
  return '<article class="result-row"><span class="result-index">'+String(i+1).padStart(2,"0")+'</span><div><strong>'+esc(primary)+'</strong>'+(parts.length?'<small>'+esc(parts.join(" · "))+'</small>':"")+'</div></article>';
 }).join("");
 panel.innerHTML='<div class="result-heading"><span>'+esc(heading)+'</span><small>'+lines.length+' entries</small></div><div class="result-list">'+(rows||'<p class="result-empty">No data returned.</p>')+'</div>';
}
function renderPorts(output){
 const unique=new Map();
 String(output||"").split(/\r?\n/).forEach(line=>{
  const match=line.trim().match(/^(TCP6?|UDP6?)\s+port\s+(\d+)$/i);
  if(!match)return;
  const proto=match[1].toUpperCase().startsWith("TCP")?"TCP":"UDP";
  const port=Number(match[2]);
  if(!port||port>65535)return;
  const key=proto+":"+port;
  if(!unique.has(key))unique.set(key,{port,proto,service:wellKnownPorts[port]||"Other / custom",state:proto==="TCP"?"LISTENING":"BOUND"});
 });
 const rows=[...unique.values()].sort((a,b)=>a.port-b.port||a.proto.localeCompare(b.proto));
 $("ports-count").textContent=rows.length;
 $("ports-tbody").innerHTML=rows.length?rows.map(r=>'<tr><td class="port-number">'+r.port+'</td><td><span class="protocol-tag">'+r.proto+'</span></td><td>'+esc(r.service)+'</td><td><span class="port-state '+(r.proto==="TCP"?"tcp-state":"udp-state")+'">'+r.state+'</span></td></tr>').join(""):'<tr><td colspan="4" class="ports-empty-cell">No listening ports detected.</td></tr>';
 $("ports-empty").hidden=rows.length>0;
 $("ports-table-wrap").hidden=rows.length===0;
 $("ports-note").textContent="Unique local listening TCP ports and bound UDP ports. Duplicate IPv4/IPv6 entries are combined. Service names are based on standard port assignments.";
}
function history(){
 $("diagnostic-history").innerHTML=state.diagnostics.length?state.diagnostics.slice(0,8).map(x=>'<li><span class="history-dot"></span><span><strong>'+esc(x.label)+'</strong><small>'+esc(x.device)+' · '+esc(x.time)+'</small></span><em>'+esc(x.result)+'</em></li>').join(""):'<li class="history-empty">No diagnostics run in this session.</li>';
}
function render(){
 const all=[...state.agents].sort((a,b)=>String(a.hostname||a.id).localeCompare(String(b.hostname||b.id))),q=$("agent-search").value.trim().toLowerCase();
 const list=all.filter(a=>[a.hostname,a.id,a.os,a.arch,a.remote_addr,a.status].some(v=>String(v||"").toLowerCase().includes(q))),online=all.filter(a=>a.status==="online").length;
 $("total").textContent=all.length;$("online").textContent=online;$("offline").textContent=all.length-online;
 $("agents").innerHTML=list.length?list.map(a=>'<tr class="agent-row '+(a.id===state.selectedId?"selected":"")+'" data-agent-id="'+esc(a.id)+'" tabindex="0"><td><span class="device-name">'+esc(a.hostname||a.id)+'</span><span class="device-id">'+esc(a.id)+'</span></td><td>'+esc(a.os)+' <span class="platform-separator">/</span> '+esc(a.arch)+'</td><td class="mono">'+esc(a.remote_addr)+'</td><td><span class="status '+(a.status==="online"?"online":"offline")+'">'+esc(a.status)+'</span></td><td>'+esc(time(a.last_seen))+'</td><td class="row-arrow">›</td></tr>').join(""):'<tr><td colspan="6" class="empty">No matching devices.</td></tr>';
 if(state.selectedId&&!selected()){state.selectedId=null;$("device-panel").hidden=true;}
 const a=selected();if(a){$("device-panel").hidden=false;$("selected-name").textContent=a.hostname||a.id;$("selected-meta").textContent=a.os+" / "+a.arch+" · "+a.remote_addr;$("selected-status").textContent=a.status;$("selected-status").className="status "+(a.status==="online"?"online":"offline");}
 document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=!a||a.status!=="online");charts();if(state.selectedId)loadMetrics();
}
async function refresh(){
 if(state.refreshing)return;state.refreshing=true;$("refresh").disabled=true;
 try{
  const rs=await Promise.all([fetch("/api/health",{cache:"no-store"}),fetch("/api/agents",{cache:"no-store"})]);if(!rs[0].ok||!rs[1].ok)throw Error("API request failed");
  const health=await rs[0].json(),agents=await rs[1].json();state.agents=Array.isArray(agents)?agents:[];
  $("api-state").textContent="API connected · v"+(health.version||"?");$("api-dot").classList.remove("offline-dot");$("updated").textContent="Updated "+new Date().toLocaleTimeString();
  state.onlineHistory.push({at:Date.now(),count:state.agents.filter(a=>a.status==="online").length});if(state.onlineHistory.length>24)state.onlineHistory.shift();render();
 }catch{$("api-state").textContent="API unavailable";$("api-dot").classList.add("offline-dot");$("updated").textContent="Could not reach the server. Check that LAB is running.";}
 finally{state.refreshing=false;$("refresh").disabled=false;}
}
function select(id){state.selectedId=id;state.metrics=[];$("ports-panel").hidden=true;$("output-wrap").hidden=false;$("diagnostic-output").textContent="Choose a diagnostic above to get started.";$("diagnostic-state").textContent="Ready";render();$("device-panel").scrollIntoView({behavior:"smooth",block:"nearest"});}
async function run(action){
 const a=selected();if(!a||a.status!=="online")return;if(state.requestTimer)clearTimeout(state.requestTimer);
 const out=$("diagnostic-output"),status=$("diagnostic-state"),record={label:labels[action],device:a.hostname||a.id,time:new Date().toLocaleTimeString(),result:"Pending"};
 document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=true);$("ports-panel").hidden=true;$("output-wrap").hidden=false;out.textContent="Running "+labels[action]+"…";status.textContent="Sending request";
 try{
  const response=await fetch("/api/agents/"+encodeURIComponent(a.id)+"/diagnostics",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:action,target:$("network-target").value.trim()})});
  if(!response.ok)throw Error((await response.text())||"Request failed ("+response.status+")");const d=await response.json(),started=Date.now();status.textContent="Waiting for agent";
  const poll=async()=>{
   try{const rr=await fetch("/api/diagnostics/"+encodeURIComponent(d.id),{cache:"no-store"});if(!rr.ok)throw Error("Could not retrieve diagnostic result");const result=await rr.json();
    if(result.status==="complete"){if(action==="ports"){$("output-wrap").hidden=true;$("ports-panel").hidden=false;renderPorts(result.output);}else{renderDiagnostic(action,result.output||"");}status.textContent="Completed · "+labels[action];record.result="Complete";return;}
    if(Date.now()-started>30000){$("ports-panel").hidden=true;$("output-wrap").hidden=false;status.textContent="Timed out";out.textContent="No response received within 30 seconds. Check that the agent is still connected.";record.result="Timed out";return;}
    state.requestTimer=setTimeout(poll,900);
   }catch(e){$("ports-panel").hidden=true;$("output-wrap").hidden=false;status.textContent="Could not retrieve result";out.textContent=e.message;record.result="Failed";}
  };await poll();
 }catch(e){$("ports-panel").hidden=true;$("output-wrap").hidden=false;status.textContent="Request failed";out.textContent=e.message;record.result="Failed";}
 finally{state.diagnostics.unshift(record);state.diagnostics=state.diagnostics.slice(0,8);history();document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=!selected()||selected().status!=="online");}
}
$("agents").addEventListener("click",e=>{const row=e.target.closest("[data-agent-id]");if(row)select(row.dataset.agentId);});
$("agents").addEventListener("keydown",e=>{const row=e.target.closest("[data-agent-id]");if(row&&(e.key==="Enter"||e.key===" ")){e.preventDefault();select(row.dataset.agentId);}});
document.querySelectorAll(".diagnostic").forEach(b=>b.addEventListener("click",()=>run(b.dataset.action)));
$("refresh").addEventListener("click",refresh);$("agent-search").addEventListener("input",render);$("clear-history").addEventListener("click",()=>{state.diagnostics=[];history();});
refresh();setInterval(refresh,4000);