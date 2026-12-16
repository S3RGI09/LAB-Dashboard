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
 const lines=String(output||"").split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 const heading=labels[action]||"Diagnostic";
 if(action==="ping"){renderPing(panel,lines);return;}
 if(action==="traceroute"){renderTraceroute(panel,lines);return;}
 const rows=lines.map((line,i)=>{
  const parts=line.split(/\s{2,}/);
  const primary=parts.shift()||line;
  return '<article class="result-row"><span class="result-index">'+String(i+1).padStart(2,"0")+'</span><div><strong>'+esc(primary)+'</strong>'+(parts.length?'<small>'+esc(parts.join(" · "))+'</small>':"")+'</div></article>';
 }).join("");
 panel.innerHTML='<div class="result-heading"><span>'+esc(heading)+'</span><small>'+lines.length+' entries</small></div><div class="result-list">'+(rows||'<p class="result-empty">No data returned.</p>')+'</div>';
}
function extractTarget(lines){
 const line=lines.find(x=>/^TARGET\s+/i.test(x));
 if(!line)return "Unknown target";
 return line.replace(/^TARGET\s+/i,"").trim();
}
function renderPing(panel,lines){
 const target=extractTarget(lines);
 const packetLine=lines.find(x=>/packets transmitted/i.test(x))||"";
 const latencyLine=lines.find(x=>/^rtt /i.test(x))||"";
 const packetMatch=packetLine.match(/(\d+)\s+packets transmitted,\s*(\d+)\s+received,\s*([\d.]+)%\s+packet loss/i);
 const latencyMatch=latencyLine.match(/=\s*([\d.]+)\/([\d.]+)\/([\d.]+)\/([\d.]+)\s*ms/i);
 const replies=lines.map(line=>{
  const m=line.match(/^\d+\s+bytes from\s+(.+?):\s*icmp_seq=(\d+)\s+ttl=(\d+)\s+time=([\d.]+)\s*ms/i);
  return m?{host:m[1],seq:m[2],ttl:m[3],ms:Number(m[4])}:null;
 }).filter(Boolean);
 const sent=packetMatch?Number(packetMatch[1]):replies.length;
 const received=packetMatch?Number(packetMatch[2]):replies.length;
 const loss=packetMatch?Number(packetMatch[3]):(sent?100*(sent-received)/sent:0);
 const avg=latencyMatch?Number(latencyMatch[2]):(replies.length?replies.reduce((n,r)=>n+r.ms,0)/replies.length:null);
 const min=latencyMatch?Number(latencyMatch[1]):(replies.length?Math.min(...replies.map(r=>r.ms)):null);
 const max=latencyMatch?Number(latencyMatch[3]):(replies.length?Math.max(...replies.map(r=>r.ms)):null);
 const status=received===sent&&sent>0?"success":received>0?"partial":"failure";
 const statCards='<div class="net-stat-grid"><article><span>PACKETS</span><strong>'+received+' <small>/ '+sent+'</small></strong></article><article><span>PACKET LOSS</span><strong class="'+(loss===0?'net-good':loss<100?'net-warn':'net-bad')+'">'+loss.toFixed(0)+'%</strong></article><article><span>AVG LATENCY</span><strong>'+(avg===null?'—':avg.toFixed(2)+' <small>ms</small>')+'</strong></article></div>';
 const latency='<div class="net-latency"><span>MIN <b>'+(min===null?'—':min.toFixed(2)+' ms')+'</b></span><span>MAX <b>'+(max===null?'—':max.toFixed(2)+' ms')+'</b></span><span>JITTER <b>'+(latencyMatch?Number(latencyMatch[4]).toFixed(2)+' ms':'—')+'</b></span></div>';
 const rows=replies.map(r=>'<div class="ping-reply"><span class="reply-check">✓</span><span class="reply-seq">SEQ '+r.seq+'</span><strong>'+esc(r.host)+'</strong><span>TTL '+r.ttl+'</span><b>'+r.ms.toFixed(2)+' ms</b></div>').join("");
 panel.innerHTML='<div class="net-result"><div class="net-result-head"><div><p class="eyebrow">ICMP ECHO</p><h3>Ping result</h3><span class="net-target">'+esc(target)+'</span></div><span class="net-state '+status+'">'+(status==="success"?"REACHABLE":status==="partial"?"PARTIAL":"NO REPLY")+'</span></div>'+statCards+latency+'<div class="net-section-title"><span>REPLIES</span><small>'+replies.length+' of '+sent+' received</small></div><div class="ping-replies">'+(rows||'<p class="net-empty">No ICMP replies received.</p>')+'</div></div>';
}
function renderTraceroute(panel,lines){
 const target=extractTarget(lines);
 const hops=lines.map(line=>{
  const m=line.match(/^(\d+)\s+(.+)$/);if(!m)return null;
  const hop=Number(m[1]),rest=m[2].trim();
  if(!Number.isInteger(hop)||hop<1||hop>64)return null;
  if(rest==="*"||/^\*\s+\*\s+\*/.test(rest))return {hop,host:"No response",times:[],timeout:true};
  const times=[...rest.matchAll(/([\d.]+)\s*ms/gi)].map(x=>Number(x[1]));
  const host=rest.replace(/\s+[\d.]+\s*ms/gi,"").replace(/\s*[·•]\s*/g," ").replace(/\s+/g," ").trim();
  return {hop,host:host||"Unknown host",times,timeout:times.length===0};
 }).filter(Boolean);
 const rows=hops.map(h=>{
  const timing=h.times.length?h.times.map(t=>t.toFixed(2)+" ms").join(" · "):"Request timed out";
  return '<div class="trace-hop"><span class="trace-hop-num">'+String(h.hop).padStart(2,"0")+'</span><span class="trace-hop-line"></span><div class="trace-hop-info"><strong>'+esc(h.host)+'</strong><small>'+(h.timeout?'<span class="net-timeout">NO RESPONSE</span>':esc(timing))+'</small></div></div>';
 }).join("");
 const targetHost=(target.match(/\(([^)]+)\)/)||[])[1]||target.split(" ")[0];
 const reached=hops.some(h=>h.host===targetHost||h.host.includes(targetHost));
 panel.innerHTML='<div class="net-result"><div class="net-result-head"><div><p class="eyebrow">ROUTE TRACE</p><h3>Traceroute result</h3><span class="net-target">'+esc(target)+'</span></div><span class="net-state '+(reached?"success":"partial")+'">'+(reached?"DESTINATION REACHED":"TRACE COMPLETE")+'</span></div><div class="trace-summary"><strong>'+hops.length+'</strong><span>hops reported</span><span class="trace-limit">12 hop limit</span></div><div class="net-section-title"><span>NETWORK PATH</span><small>'+hops.length+' entries</small></div><div class="trace-list">'+(rows||'<p class="net-empty">No hop data returned.</p>')+'</div></div>';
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