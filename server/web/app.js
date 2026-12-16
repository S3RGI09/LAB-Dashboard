const $ = id => document.getElementById(id);
const state = { agents: [], selectedId: null, requestTimer: null, refreshing: false, onlineHistory: [], diagnostics: [] };
const labels = { status:"System status", uptime:"Uptime", memory:"Memory", disk:"Disk", processes:"Processes" };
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
 document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=!a||a.status!=="online");charts();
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
function select(id){state.selectedId=id;$("diagnostic-output").textContent="Choose a diagnostic above to get started.";$("diagnostic-state").textContent="Ready";render();$("device-panel").scrollIntoView({behavior:"smooth",block:"nearest"});}
async function run(action){
 const a=selected();if(!a||a.status!=="online")return;if(state.requestTimer)clearTimeout(state.requestTimer);
 const out=$("diagnostic-output"),status=$("diagnostic-state"),record={label:labels[action],device:a.hostname||a.id,time:new Date().toLocaleTimeString(),result:"Pending"};
 document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=true);out.textContent="Running "+labels[action]+"…";status.textContent="Sending request";
 try{
  const response=await fetch("/api/agents/"+encodeURIComponent(a.id)+"/diagnostics",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:action})});
  if(!response.ok)throw Error((await response.text())||"Request failed ("+response.status+")");const d=await response.json(),started=Date.now();status.textContent="Waiting for agent";
  const poll=async()=>{
   try{const rr=await fetch("/api/diagnostics/"+encodeURIComponent(d.id),{cache:"no-store"});if(!rr.ok)throw Error("Could not retrieve diagnostic result");const result=await rr.json();
    if(result.status==="complete"){out.textContent=result.output||"The agent returned no output.";status.textContent="Completed · "+labels[action];record.result="Complete";return;}
    if(Date.now()-started>30000){status.textContent="Timed out";out.textContent="No response received within 30 seconds. Check that the agent is still connected.";record.result="Timed out";return;}
    state.requestTimer=setTimeout(poll,900);
   }catch(e){status.textContent="Could not retrieve result";out.textContent=e.message;record.result="Failed";}
  };await poll();
 }catch(e){status.textContent="Request failed";out.textContent=e.message;record.result="Failed";}
 finally{state.diagnostics.unshift(record);state.diagnostics=state.diagnostics.slice(0,8);history();document.querySelectorAll(".diagnostic").forEach(b=>b.disabled=!selected()||selected().status!=="online");}
}
$("agents").addEventListener("click",e=>{const row=e.target.closest("[data-agent-id]");if(row)select(row.dataset.agentId);});
$("agents").addEventListener("keydown",e=>{const row=e.target.closest("[data-agent-id]");if(row&&(e.key==="Enter"||e.key===" ")){e.preventDefault();select(row.dataset.agentId);}});
document.querySelectorAll(".diagnostic").forEach(b=>b.addEventListener("click",()=>run(b.dataset.action)));
$("refresh").addEventListener("click",refresh);$("agent-search").addEventListener("input",render);$("clear-history").addEventListener("click",()=>{state.diagnostics=[];history();});
refresh();setInterval(refresh,4000);