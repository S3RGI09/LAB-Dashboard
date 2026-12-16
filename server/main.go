package main

import (
	"bufio"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const (
	discoveryPort = 39001
	defaultTCPPort = 9000
	maxMessageSize = 4096
)

var allowedDiagnostics = map[string]bool{
	"status": true, "uptime": true, "memory": true, "disk": true, "processes": true, "ports": true, "services": true, "network": true, "neighbors": true, "ping": true, "traceroute": true,
}

type Agent struct {
	ID string `json:"id"`
	Hostname string `json:"hostname"`
	OS string `json:"os"`
	Arch string `json:"arch"`
	RemoteAddr string `json:"remote_addr"`
	Status string `json:"status"`
	LastSeen time.Time `json:"last_seen"`
	FirstSeen time.Time `json:"first_seen"`
}
type Message struct {
	Type string `json:"type"`
	ID string `json:"id"`
	Token string `json:"token"`
	Hostname string `json:"hostname,omitempty"`
	OS string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
	Action string `json:"action,omitempty"`
	Target string `json:"target,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Output string `json:"output,omitempty"`
	CPUPercent float64 `json:"cpu_percent"`
	MemTotalMB uint64 `json:"mem_total_mb"`
	MemUsedMB uint64 `json:"mem_used_mb"`
	DiskTotalGB uint64 `json:"disk_total_gb"`
	DiskUsedGB uint64 `json:"disk_used_gb"`
	NetRXBytes uint64 `json:"net_rx_bytes"`
	NetTXBytes uint64 `json:"net_tx_bytes"`
}
type MetricsSample struct {
	AgentID string `json:"agent_id"`
	Timestamp time.Time `json:"timestamp"`
	CPUPercent float64 `json:"cpu_percent"`
	MemTotalMB uint64 `json:"mem_total_mb"`
	MemUsedMB uint64 `json:"mem_used_mb"`
	DiskTotalGB uint64 `json:"disk_total_gb"`
	DiskUsedGB uint64 `json:"disk_used_gb"`
	NetRXBytes uint64 `json:"net_rx_bytes"`
	NetTXBytes uint64 `json:"net_tx_bytes"`
	RXRate float64 `json:"rx_bytes_sec"`
	TXRate float64 `json:"tx_bytes_sec"`
}
type Diagnostic struct {
	ID string `json:"id"`
	AgentID string `json:"agent_id"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Status string `json:"status"`
	Output string `json:"output,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}
type Server struct {
	db *sql.DB
	mu sync.RWMutex
	agents map[string]Agent
	pending map[string][]Diagnostic
	diagnostics map[string]Diagnostic
	lastMetrics map[string]MetricsSample
	tcpPort int
	token string
}

func main() {
	token := os.Getenv("LAB_SHARED_TOKEN")
	if len(token) < 24 { log.Fatal("Set LAB_SHARED_TOKEN to a random secret of at least 24 characters") }
	tcpPort := envInt("LAB_TCP_PORT", defaultTCPPort)
	listenAddr := env("LAB_LISTEN_ADDR", "0.0.0.0:"+strconv.Itoa(tcpPort))
	dbPath := env("LAB_DB_PATH", "lab-control-center.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil && filepath.Dir(dbPath) != "." { log.Fatal(err) }
	db, err := sql.Open("sqlite", dbPath); if err != nil { log.Fatal(err) }; defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS agents (
	 id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL,
	 remote_addr TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
	CREATE TABLE IF NOT EXISTS metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, ts TEXT NOT NULL, cpu REAL NOT NULL, mem_total INTEGER NOT NULL, mem_used INTEGER NOT NULL, disk_total INTEGER NOT NULL, disk_used INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
	CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, ts)`); err != nil { log.Fatal(err) }
	s := &Server{db:db, agents:make(map[string]Agent), pending:make(map[string][]Diagnostic), diagnostics:make(map[string]Diagnostic), lastMetrics:make(map[string]MetricsSample), tcpPort:tcpPort, token:token}
	if err := s.loadAgents(); err != nil { log.Fatal(err) }
	go s.discoveryBroadcaster(); go s.markOfflineLoop(); go s.tcpListener(listenAddr)
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.Dir("server/web")))
	mux.HandleFunc("/api/agents", s.handleAgents)
	mux.HandleFunc("/api/metrics", s.handleMetrics)
	mux.HandleFunc("/api/agents/", s.handleAgentDiagnostics)
	mux.HandleFunc("/api/diagnostics/", s.handleDiagnosticResult)
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, map[string]string{"status":"ok","version":"0.6.0"}) })
	httpAddr := env("LAB_HTTP_ADDR", "127.0.0.1:8080")
	log.Printf("LAB Control Center v0.6.0")
	log.Printf("Dashboard: http://%s", httpAddr)
	log.Printf("TCP agent listener: %s", listenAddr)
	log.Printf("LAN discovery: UDP %d", discoveryPort)
	log.Fatal(http.ListenAndServe(httpAddr, securityHeaders(mux)))
}

func (s *Server) loadAgents() error {
	rows, err := s.db.Query(`SELECT id,hostname,os,arch,remote_addr,first_seen,last_seen FROM agents`); if err != nil { return err }; defer rows.Close()
	for rows.Next() { var a Agent; var first,last string
		if err:=rows.Scan(&a.ID,&a.Hostname,&a.OS,&a.Arch,&a.RemoteAddr,&first,&last); err!=nil{return err}
		a.FirstSeen,_=time.Parse(time.RFC3339Nano,first); a.LastSeen,_=time.Parse(time.RFC3339Nano,last); a.Status="offline"; s.agents[a.ID]=a
	}; return rows.Err()
}
func (s *Server) tcpListener(addr string) {
	ln,err:=net.Listen("tcp",addr); if err!=nil{log.Fatalf("TCP listener: %v",err)}
	for { c,err:=ln.Accept(); if err!=nil{log.Printf("Accept: %v",err);continue}; go s.handleAgent(c) }
}
func (s *Server) handleAgent(conn net.Conn) {
	defer conn.Close(); remote:=conn.RemoteAddr().String(); reader:=bufio.NewReaderSize(conn,maxMessageSize)
	for {
		_ = conn.SetDeadline(time.Now().Add(25*time.Second))
		line,err:=reader.ReadSlice('\n'); if err!=nil{return}; if len(line)>maxMessageSize{return}
		var m Message; if json.Unmarshal(line,&m)!=nil{return}
		if len(m.ID)<1||len(m.ID)>80||strings.ContainsAny(m.ID,"\r\n"){return}
		if subtle.ConstantTimeCompare([]byte(m.Token),[]byte(s.token))!=1 { log.Printf("Rejected unauthenticated agent from %s",remote); return }
		now:=time.Now().UTC()
		switch m.Type {
		case "REGISTER":
			if len(m.Hostname)>255||len(m.OS)>80||len(m.Arch)>80{return}
			s.mu.Lock(); old,exists:=s.agents[m.ID]; first:=now; if exists{first=old.FirstSeen}
			a:=Agent{ID:m.ID,Hostname:m.Hostname,OS:m.OS,Arch:m.Arch,RemoteAddr:remote,Status:"online",LastSeen:now,FirstSeen:first}; s.agents[m.ID]=a; s.mu.Unlock()
			_,err=s.db.Exec(`INSERT INTO agents(id,hostname,os,arch,remote_addr,first_seen,last_seen) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname,os=excluded.os,arch=excluded.arch,remote_addr=excluded.remote_addr,last_seen=excluded.last_seen`,a.ID,a.Hostname,a.OS,a.Arch,a.RemoteAddr,a.FirstSeen.Format(time.RFC3339Nano),a.LastSeen.Format(time.RFC3339Nano))
			if err!=nil{log.Printf("Database write: %v",err);return}; log.Printf("Agent registered: %s (%s)",a.ID,remote)
			if writeReply(conn,map[string]string{"type":"REGISTER_ACK"})!=nil{return}
		case "HEARTBEAT":
			s.mu.Lock(); a,ok:=s.agents[m.ID]; if ok{a.Status="online";a.LastSeen=now;a.RemoteAddr=remote;s.agents[m.ID]=a}; previous,hasPrevious:=s.lastMetrics[m.ID]; sample:=MetricsSample{AgentID:m.ID,Timestamp:now,CPUPercent:m.CPUPercent,MemTotalMB:m.MemTotalMB,MemUsedMB:m.MemUsedMB,DiskTotalGB:m.DiskTotalGB,DiskUsedGB:m.DiskUsedGB,NetRXBytes:m.NetRXBytes,NetTXBytes:m.NetTXBytes}; if hasPrevious&&now.After(previous.Timestamp){seconds:=now.Sub(previous.Timestamp).Seconds();if seconds>0&&sample.NetRXBytes>=previous.NetRXBytes&&sample.NetTXBytes>=previous.NetTXBytes{sample.RXRate=float64(sample.NetRXBytes-previous.NetRXBytes)/seconds;sample.TXRate=float64(sample.NetTXBytes-previous.NetTXBytes)/seconds}};s.lastMetrics[m.ID]=sample;s.mu.Unlock()
			if !ok{_ = writeReply(conn,map[string]string{"type":"ERROR"});return}
			if _,err=s.db.Exec(`UPDATE agents SET remote_addr=?,last_seen=? WHERE id=?`,remote,now.Format(time.RFC3339Nano),m.ID);err!=nil{return}
			if m.MemTotalMB>0 { if _,err=s.db.Exec(`INSERT INTO metrics(agent_id,ts,cpu,mem_total,mem_used,disk_total,disk_used,rx,tx) VALUES(?,?,?,?,?,?,?,?,?)`,m.ID,now.Format(time.RFC3339Nano),m.CPUPercent,m.MemTotalMB,m.MemUsedMB,m.DiskTotalGB,m.DiskUsedGB,m.NetRXBytes,m.NetTXBytes);err!=nil{log.Printf("Metrics write: %v",err)} }
			reply:=map[string]string{"type":"HEARTBEAT_ACK"}
			s.mu.Lock(); queue:=s.pending[m.ID]; if len(queue)>0 { d:=queue[0]; s.pending[m.ID]=queue[1:]; reply["action"]=d.Action; reply["request_id"]=d.ID; if d.Target!="" { reply["target"]=d.Target } }; s.mu.Unlock()
			if writeReply(conn,reply)!=nil{return}
		case "RESULT":
			if len(m.RequestID)>80||len(m.Output)>2048{return}
			s.mu.Lock(); d,ok:=s.diagnostics[m.RequestID]; if ok&&d.AgentID==m.ID&&d.Status=="queued" { d.Status="complete"; d.Output=m.Output; done:=time.Now().UTC(); d.CompletedAt=&done; s.diagnostics[d.ID]=d }; s.mu.Unlock()
		default:return
		}
	}
}
func writeReply(c net.Conn,v any) error { b,err:=json.Marshal(v);if err!=nil{return err};b=append(b,'\n');_,err=c.Write(b);return err }
func (s *Server) discoveryBroadcaster() {
	conn,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4zero,Port:0});if err!=nil{log.Printf("Discovery disabled: %v",err);return};defer conn.Close()
	raw,err:=conn.SyscallConn();if err==nil{_ = raw.Control(func(fd uintptr){if e:=syscall.SetsockoptInt(int(fd),syscall.SOL_SOCKET,syscall.SO_BROADCAST,1);e!=nil{log.Printf("Enable broadcast: %v",e)}})}
	dest:=&net.UDPAddr{IP:net.IPv4bcast,Port:discoveryPort};payload:=[]byte(fmt.Sprintf("LABC2_DISCOVERY:%d",s.tcpPort));ticker:=time.NewTicker(3*time.Second);defer ticker.Stop()
	for{if _,err:=conn.WriteToUDP(payload,dest);err!=nil{log.Printf("Discovery broadcast: %v",err)};<-ticker.C}
}
func (s *Server) markOfflineLoop() {
	t:=time.NewTicker(5*time.Second);defer t.Stop()
	for now:=range t.C{cutoff:=now.UTC().Add(-35*time.Second);s.mu.Lock();for id,a:=range s.agents{if a.LastSeen.Before(cutoff){a.Status="offline";s.agents[id]=a}};s.mu.Unlock()}
}
func (s *Server) handleAgents(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodGet{http.Error(w,"method not allowed",405);return};s.mu.RLock();out:=make([]Agent,0,len(s.agents));for _,a:=range s.agents{out=append(out,a)};s.mu.RUnlock();sort.Slice(out,func(i,j int)bool{return out[i].ID<out[j].ID});writeJSON(w,out)
}
func (s *Server) handleMetrics(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodGet { http.Error(w,"method not allowed",405);return }
	agentID:=r.URL.Query().Get("agent_id");if agentID=="" { http.Error(w,"agent_id is required",400);return }
	limit:=300;if raw:=r.URL.Query().Get("limit");raw!="" { if n,e:=strconv.Atoi(raw);e==nil&&n>0&&n<=1000 { limit=n } }
	rows,err:=s.db.Query(`SELECT ts,cpu,mem_total,mem_used,disk_total,disk_used,rx,tx FROM metrics WHERE agent_id=? ORDER BY id DESC LIMIT ?`,agentID,limit);if err!=nil{http.Error(w,"metrics unavailable",500);return};defer rows.Close()
	out:=make([]MetricsSample,0);var prevRX,prevTX uint64;var prevTime time.Time
	for rows.Next(){var v MetricsSample;var ts string;if err:=rows.Scan(&ts,&v.CPUPercent,&v.MemTotalMB,&v.MemUsedMB,&v.DiskTotalGB,&v.DiskUsedGB,&v.NetRXBytes,&v.NetTXBytes);err!=nil{http.Error(w,"metrics read failed",500);return};v.AgentID=agentID;v.Timestamp,_=time.Parse(time.RFC3339Nano,ts);if !prevTime.IsZero()&&prevTime.After(v.Timestamp){sec:=prevTime.Sub(v.Timestamp).Seconds();if sec>0&&prevRX>=v.NetRXBytes&&prevTX>=v.NetTXBytes{v.RXRate=float64(prevRX-v.NetRXBytes)/sec;v.TXRate=float64(prevTX-v.NetTXBytes)/sec}};prevRX=v.NetRXBytes;prevTX=v.NetTXBytes;prevTime=v.Timestamp;out=append(out,v)}
	if err:=rows.Err();err!=nil{http.Error(w,"metrics read failed",500);return}
	for i,j:=0,len(out)-1;i<j;i,j=i+1,j-1{out[i],out[j]=out[j],out[i]}
	for i:=1;i<len(out);i++{prev,cur:=out[i-1],out[i];sec:=cur.Timestamp.Sub(prev.Timestamp).Seconds();if sec>0&&cur.NetRXBytes>=prev.NetRXBytes&&cur.NetTXBytes>=prev.NetTXBytes{out[i].RXRate=float64(cur.NetRXBytes-prev.NetRXBytes)/sec;out[i].TXRate=float64(cur.NetTXBytes-prev.NetTXBytes)/sec}}
	writeJSON(w,out)
}
func (s *Server) handleAgentDiagnostics(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPost{http.Error(w,"method not allowed",405);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/agents/");id=strings.TrimSuffix(id,"/diagnostics")
	if id==""||strings.Contains(id,"/"){http.NotFound(w,r);return}
	var req struct{Action string `json:"action"`; Target string `json:"target"`}
	r.Body=http.MaxBytesReader(w,r.Body,256);defer r.Body.Close()
	if err:=json.NewDecoder(r.Body).Decode(&req);err!=nil{http.Error(w,"invalid request",400);return}
	if !allowedDiagnostics[req.Action]{http.Error(w,"unsupported diagnostic action",400);return}
	if req.Action=="ping" || req.Action=="traceroute" {
		if len(req.Target)==0 || len(req.Target)>253 { http.Error(w,"a valid target is required",400); return }
		for _,ch:=range req.Target { if !((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||(ch>='0'&&ch<='9')||ch=='.'||ch=='-') { http.Error(w,"target must be a hostname or IPv4 address",400); return } }
	} else { req.Target="" }
	s.mu.Lock();a,ok:=s.agents[id];if !ok{s.mu.Unlock();http.NotFound(w,r);return};if a.Status!="online"{s.mu.Unlock();http.Error(w,"agent is offline",409);return}
	d:=Diagnostic{ID:fmt.Sprintf("%d",time.Now().UnixNano()),AgentID:id,Action:req.Action,Target:req.Target,Status:"queued",CreatedAt:time.Now().UTC()}
	s.diagnostics[d.ID]=d;s.pending[id]=append(s.pending[id],d);s.mu.Unlock();writeJSON(w,d)
}
func (s *Server) handleDiagnosticResult(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodGet{http.Error(w,"method not allowed",405);return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/diagnostics/");s.mu.RLock();d,ok:=s.diagnostics[id];s.mu.RUnlock();if !ok{http.NotFound(w,r);return};writeJSON(w,d)
}
func writeJSON(w http.ResponseWriter,v any){w.Header().Set("Content-Type","application/json; charset=utf-8");w.Header().Set("Cache-Control","no-store");_ = json.NewEncoder(w).Encode(v)}
func securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("X-Frame-Options","DENY");w.Header().Set("Referrer-Policy","no-referrer");w.Header().Set("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'");next.ServeHTTP(w,r)})}
func env(k,fallback string)string{if v:=os.Getenv(k);v!=""{return v};return fallback}
func envInt(k string,fallback int)int{v:=os.Getenv(k);if v==""{return fallback};n,e:=strconv.Atoi(v);if e!=nil||n<1||n>65535{log.Printf("Invalid %s; using default",k);return fallback};return n}

var _ io.Reader
