package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

const testToken = "test-token-0123456789-abcdef"

type rig struct {
	store *store
	hub   *hub
	mon   *monitors
	al    *alerter
	addr  string
	http  *httptest.Server
}

func newRig(t *testing.T, cfg config) *rig {
	t.Helper()
	st, err := openStore(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{store: st}
	if r.hub, err = newHub(st, testToken); err != nil {
		t.Fatal(err)
	}
	if r.mon, err = newMonitors(st); err != nil {
		t.Fatal(err)
	}
	if r.al, err = newAlerter(st, r.hub, r.mon); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.hub.serve(ctx, ln) }()
	r.mon.start(ctx)
	a := &api{cfg: cfg, store: st, hub: r.hub, monitors: r.mon, alerts: r.al, started: time.Now()}
	r.http = httptest.NewServer(a.handler(fstest.MapFS{"index.html": {Data: []byte("ok")}}))
	t.Cleanup(func() { r.http.Close(); cancel(); <-done; r.mon.wait(); st.Close() })
	return r
}

func (r *rig) call(t *testing.T, method, path string, body any, out any) int {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, r.http.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return res.StatusCode
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

// ---- protocol ----

type fakeAgent struct {
	net.Conn
	r   *bufio.Reader
	key []byte
	seq int
}

func dialFake(t *testing.T, addr, token, id string) (*fakeAgent, bool) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	a := &fakeAgent{Conn: c, r: bufio.NewReader(c)}
	var hello, welcome handshake
	line, _ := a.r.ReadBytes('\n')
	if json.Unmarshal(line, &hello) != nil {
		t.Fatalf("bad hello %q", line)
	}
	nonce := randomHex(16)
	ctx := hello.Nonce + "|" + nonce + "|" + id
	b, _ := json.Marshal(handshake{Type: "AUTH", ID: id, Nonce: nonce, MAC: sign([]byte(token), "agent|"+ctx)})
	_, _ = c.Write(append(b, '\n'))
	line, err = a.r.ReadBytes('\n')
	if err != nil {
		return a, false
	}
	if strings.Contains(string(line), token) {
		t.Fatal("the token was sent over the network")
	}
	if json.Unmarshal(line, &welcome) != nil || welcome.MAC != sign([]byte(token), "server|"+ctx) {
		t.Fatal("the server did not prove it knows the token")
	}
	a.key = []byte(sign([]byte(token), "session|"+ctx))
	return a, true
}

func (a *fakeAgent) frame(body string) string {
	f := sign(a.key, "A|"+itoa(a.seq)+"|"+body) + " " + body + "\n"
	a.seq++
	return f
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (a *fakeAgent) roundTrip(raw string) error {
	if _, err := a.Write([]byte(raw)); err != nil {
		return err
	}
	_, err := a.r.ReadBytes('\n')
	return err
}

func TestProtocolSecurity(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{})
	if _, ok := dialFake(t, r.addr, "wrong-token-0123456789-abcdef", "agent-wrong"); ok {
		t.Fatal("wrong secret accepted")
	}
	a, ok := dialFake(t, r.addr, testToken, "agent-good")
	if !ok {
		t.Fatal("valid agent rejected")
	}
	if err := a.roundTrip(a.frame(`{"type":"REGISTER","hostname":"one"}`)); err != nil {
		t.Fatal(err)
	}
	beat := a.frame(`{"type":"HEARTBEAT","cpu":5,"mem_total":100,"mem_used":50}`)
	if err := a.roundTrip(beat); err != nil {
		t.Fatal(err)
	}
	if err := a.roundTrip(beat); err == nil {
		t.Fatal("replayed frame accepted")
	}
	b, _ := dialFake(t, r.addr, testToken, "agent-good")
	if err := b.roundTrip(strings.Replace(b.frame(`{"type":"REGISTER","hostname":"one"}`), "one", "two", 1)); err == nil {
		t.Fatal("tampered frame accepted")
	}
	c, _ := dialFake(t, r.addr, testToken, "agent-good")
	if err := c.roundTrip(c.frame(`{"type":"HEARTBEAT"}`)); err == nil {
		t.Fatal("heartbeat accepted before registration")
	}
	if n := len(r.hub.snapshot()); n != 1 {
		t.Fatalf("got %d devices, want 1", n)
	}
}

func TestReconnectReplacesSession(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{})
	reg := `{"type":"REGISTER","hostname":"h"}`
	a, _ := dialFake(t, r.addr, testToken, "agent-same")
	if err := a.roundTrip(a.frame(reg)); err != nil {
		t.Fatal(err)
	}
	b, _ := dialFake(t, r.addr, testToken, "agent-same")
	if err := b.roundTrip(b.frame(reg)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.r.ReadByte(); err == nil {
		t.Fatal("the old connection stayed open")
	}
	time.Sleep(100 * time.Millisecond)
	if r.hub.snapshot()[0].Status != "online" {
		t.Fatal("closing the old connection marked the device offline")
	}
}

func TestMalformedPeers(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{})
	for _, s := range []string{"", "\n", "GET / HTTP/1.1\r\n\r\n", strings.Repeat("x", 200000), `{"type":"AUTH","id":"../../etc","nonce":"","mac":""}` + "\n"} {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte(s))
		c.Close()
	}
	if _, ok := dialFake(t, r.addr, testToken, "agent-after"); !ok {
		t.Fatal("the server stopped accepting agents")
	}
}

// ---- real C agent ----

func buildAgent(t *testing.T) string {
	t.Helper()
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is not installed")
	}
	bin := filepath.Join(t.TempDir(), "agent")
	out, err := exec.Command(gcc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover", "-o", bin, "../agent/agent.c").CombinedOutput()
	if err != nil {
		t.Fatalf("build agent: %v\n%s", err, out)
	}
	return bin
}

type safeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *safeLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func startAgent(t *testing.T, bin, server, token string) (*exec.Cmd, *safeLog) {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LAB_STATE_DIR=" + t.TempDir(), "LAB_SHARED_TOKEN=" + token, "LAB_SERVER=" + server}
	l := &safeLog{}
	cmd.Stdout, cmd.Stderr = l, l
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, l
}

func TestRealAgent(t *testing.T) {
	t.Parallel()
	bin := buildAgent(t)
	r := newRig(t, config{})
	cmd, output := startAgent(t, bin, r.addr, testToken)
	var dev Device
	eventually(t, "agent telemetry", func() bool {
		s := r.hub.snapshot()
		if len(s) == 1 && s[0].Metrics != nil {
			dev = s[0]
		}
		return dev.ID != ""
	})
	if m := dev.Metrics; m.MemTotal == 0 || m.DiskTotal == 0 || m.Uptime == 0 || m.Cores == 0 {
		t.Fatalf("incomplete telemetry: %+v", m)
	}
	path := "/api/agents/" + dev.ID + "/diagnostics"
	var queued []Diagnostic
	for _, a := range []string{"status", "memory", "disk", "processes", "ports", "network", "neighbors", "ping"} {
		var d Diagnostic
		if code := r.call(t, "POST", path, map[string]string{"action": a, "target": "127.0.0.1"}, &d); code != 200 {
			t.Fatalf("%s: HTTP %d", a, code)
		}
		queued = append(queued, d)
	}
	for _, q := range queued {
		var d Diagnostic
		eventually(t, q.Action, func() bool { r.call(t, "GET", "/api/diagnostics/"+q.ID, nil, &d); return d.CompletedAt != nil })
		_, noPing := exec.LookPath("ping")
		if d.Status != "complete" && !(q.Action == "ping" && noPing != nil) {
			t.Errorf("%s: %s: %s", q.Action, d.Status, d.Output)
		}
	}
	if code := r.call(t, "DELETE", "/api/agents/"+dev.ID, nil, nil); code != 409 {
		t.Errorf("removing an online device: HTTP %d", code)
	}
	_ = cmd.Process.Signal(os.Interrupt)
	eventually(t, "clean stop", func() bool { return strings.Contains(output.String(), "Agent stopped.") })
	eventually(t, "offline", func() bool { return r.hub.snapshot()[0].Status == "offline" })
	if strings.Contains(output.String(), "ERROR") || strings.Contains(output.String(), "runtime error") {
		t.Fatalf("sanitizer report:\n%s", output)
	}
	if code := r.call(t, "DELETE", "/api/agents/"+dev.ID, nil, nil); code != 200 || len(r.hub.snapshot()) != 0 {
		t.Errorf("removing an offline device: HTTP %d", code)
	}
}

func TestRealAgentRejectsImpostor(t *testing.T) {
	t.Parallel()
	bin := buildAgent(t)
	r := newRig(t, config{})
	_, output := startAgent(t, bin, r.addr, "another-token-0123456789-abc")
	eventually(t, "rejection", func() bool { return strings.Contains(output.String(), "Authentication failed") })
	if len(r.hub.snapshot()) != 0 {
		t.Fatal("agent with a different secret was registered")
	}
}

// ---- storage ----

func TestMigratesLegacyDatabase(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE agents (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL, remote_addr TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, ts TEXT NOT NULL, cpu REAL NOT NULL, mem_total INTEGER NOT NULL, mem_used INTEGER NOT NULL, disk_total INTEGER NOT NULL, disk_used INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL);
INSERT INTO agents VALUES('dev-0001','host','Linux','x86_64','10.0.0.2:5000','2026-12-16T16:00:00.123456789Z','2026-12-16T16:10:00Z');
INSERT INTO metrics(agent_id,ts,cpu,mem_total,mem_used,disk_total,disk_used,rx,tx) VALUES
 ('dev-0001','2026-12-16T16:00:00.5Z',10,1000,500,100,25,1000,0),('dev-0001','2026-12-16T16:00:02.5Z',20,1000,500,100,25,3000,0),('dev-0001','2026-12-16T16:00:04.5Z',20,1000,500,100,25,5,0)`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second open must be a no-op
		st, err := openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := st.devices()
		if len(d) != 1 || d[0].FirstSeen != 1797436800123 || !d[0].Alerts {
			t.Fatalf("devices: %+v", d)
		}
		p, err := st.history("dev-0001", 0, 1000)
		if err != nil || len(p) != 3 {
			t.Fatalf("history: %v %+v", err, p)
		}
		if p[0].RX != nil || p[1].RX == nil || *p[1].RX != 1000 || p[2].RX != nil || p[1].Disk != 25 {
			t.Fatalf("converted samples: %+v", p)
		}
		st.Close()
	}
	if _, err := os.Stat(path + ".v0-backup"); err != nil {
		t.Fatal("no backup was made")
	}
}

func TestRestartFailsInterruptedDiagnosticsAndPrunes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "odd name?#%.db")
	st, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("database created under a different name")
	}
	if err := st.saveDiagnostic(Diagnostic{ID: "x", DeviceID: "d", Action: "ping", Status: "running", CreatedAt: 1000}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = openStore(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if d, _ := st.diagnostic("x"); d.Status != "failed" {
		t.Fatalf("status %q", d.Status)
	}
	if err := st.prune(2000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.diagnostic("x"); err == nil {
		t.Fatal("old data was not pruned")
	}
}

// ---- alerts ----

func TestAlertLifecycle(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{})
	base := time.Now().Add(time.Hour)
	dev := Device{ID: "dev-0001", Hostname: "nas", Alerts: true, Status: "online", LastSeen: base.UnixMilli(), Metrics: &Metrics{CPU: 95, MemTotal: 100, MemUsed: 10, Disks: []Disk{{"/", 1000, 100}}}}
	open := func() (out []string) {
		l, _ := r.store.alerts(true, 100)
		for _, a := range l {
			out = append(out, a.Message)
		}
		return
	}
	eval := func(after time.Duration, want int, what string) {
		t.Helper()
		r.al.evaluate(base.Add(after), []Device{dev}, nil)
		if got := open(); len(got) != want {
			t.Fatalf("%s: open alerts %q, want %d", what, got, want)
		}
	}
	setCPU := func(v float64) { m := *dev.Metrics; m.CPU = v; dev.Metrics = &m }
	eval(0, 0, "a CPU spike must not alert at once")
	eval(4*time.Minute, 0, "not sustained yet")
	setCPU(20)
	eval(270*time.Second, 0, "a dip restarts the clock")
	setCPU(95)
	eval(5*time.Minute, 0, "restarted")
	eval(11*time.Minute, 1, "sustained CPU")
	setCPU(87)
	eval(12*time.Minute, 1, "just under the limit must not flap")
	dev.Status = "offline"
	eval(13*time.Minute, 2, "offline, and the CPU alert is kept while there is no data")

	// A server restart must not lose or repeat open alerts.
	al, err := newAlerter(r.store, r.hub, r.mon)
	if err != nil {
		t.Fatal(err)
	}
	r.al = al
	eval(14*time.Minute, 2, "after restart")
	dev.Status, dev.LastSeen = "online", base.Add(15*time.Minute).UnixMilli()
	setCPU(10)
	eval(15*time.Minute, 0, "recovered")
	if n := len(r.al.queue); n != 2 {
		t.Fatalf("got %d recovery notifications, want 2", n)
	}
	m := *dev.Metrics
	m.Disks = []Disk{{"/", 1000, 950}}
	dev.Metrics = &m
	eval(16*time.Minute, 1, "full disk")
	dev.Alerts = false
	eval(17*time.Minute, 0, "muted")
	if n := len(r.al.queue); n != 3 {
		t.Fatalf("muting must close silently; %d notifications queued, want 3", n)
	}
}

func TestNotificationFormats(t *testing.T) {
	t.Parallel()
	var body, ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, ctype = string(b), r.Header.Get("Content-Type")
		if strings.HasSuffix(r.URL.Path, "/fail") {
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	n := notification{Event: "opened", Subject: "nas", Message: "Disk full"}
	for format, want := range map[string]string{"ntfy": "🔴 nas — Disk full", "discord": `"content":"🔴 nas`, "slack": `"text":"🔴 nas`, "json": `"event":"opened"`} {
		if err := deliver(context.Background(), Settings{WebhookURL: srv.URL, WebhookFormat: format}, n); err != nil || !strings.Contains(body, want) {
			t.Errorf("%s: %v %s %s", format, err, ctype, body)
		}
	}
	if err := deliver(context.Background(), Settings{WebhookURL: srv.URL + "/fail"}, n); err == nil {
		t.Error("HTTP 500 counted as delivered")
	}
	srv.Close()
	if err := deliver(context.Background(), Settings{WebhookURL: srv.URL + "/secret"}, n); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error leaks the URL: %v", err)
	}
}

// ---- monitors and API ----

func TestMonitors(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{})
	var mu sync.Mutex
	code := 200
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { mu.Lock(); defer mu.Unlock(); w.WriteHeader(code) }))
	defer site.Close()
	for _, bad := range []Monitor{{Kind: "http", Target: "file:///etc/passwd", IntervalS: 60}, {Kind: "tcp", Target: "host", IntervalS: 60}, {Kind: "ping", Target: "-f 1.1.1.1", IntervalS: 60}, {Kind: "ping", Target: "a", IntervalS: 1}, {Kind: "x", Target: "a", IntervalS: 60}} {
		if c := r.call(t, "POST", "/api/monitors", bad, nil); c != 400 {
			t.Errorf("%+v: HTTP %d", bad, c)
		}
	}
	var web, port Monitor
	r.call(t, "POST", "/api/monitors", Monitor{Kind: "http", Target: site.URL, IntervalS: 60, Enabled: true}, &web)
	r.call(t, "POST", "/api/monitors", Monitor{Kind: "tcp", Target: "127.0.0.1:1", IntervalS: 60, Enabled: true}, &port)
	status := func(id int64) string {
		var l []MonitorView
		r.call(t, "GET", "/api/monitors", nil, &l)
		for _, m := range l {
			if m.ID == id {
				return m.Status
			}
		}
		return "missing"
	}
	eventually(t, "website up", func() bool { return status(web.ID) == "up" })
	eventually(t, "port down", func() bool { return status(port.ID) == "down" })
	mu.Lock()
	code = 503
	mu.Unlock()
	path := "/api/monitors/" + itoa(int(web.ID))
	r.call(t, "PUT", path, web, nil) // saving re-checks immediately
	eventually(t, "website down", func() bool { return status(web.ID) == "down" })
	if c := r.call(t, "DELETE", path, nil, nil); c != 200 || status(web.ID) != "missing" {
		t.Errorf("delete: HTTP %d", c)
	}
	if c := r.call(t, "PUT", path, web, nil); c != 404 {
		t.Errorf("editing a deleted check: HTTP %d", c)
	}
}

func TestPingCheck(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ping"); err != nil {
		t.Skip("ping is not installed")
	}
	if c, _ := runCheck(context.Background(), Monitor{Kind: "ping", Target: "127.0.0.1"}); !c.OK {
		t.Skipf("ping does not work here: %s", c.Error)
	}
	if c, _ := runCheck(context.Background(), Monitor{Kind: "ping", Target: "does-not-exist.invalid"}); c.OK || c.Error == "" {
		t.Fatalf("%+v", c)
	}
}

func TestRequestGuard(t *testing.T) {
	t.Parallel()
	r := newRig(t, config{Password: "correct horse", AllowedHosts: []string{"lab.lan"}})
	try := func(method, host, origin, ctype, pass string) int {
		req, _ := http.NewRequest(method, r.http.URL+"/api/monitors", strings.NewReader(`{"kind":"ping","target":"127.0.0.1","interval_s":60}`))
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.Header.Set("Content-Type", ctype)
		if pass != "" {
			req.SetBasicAuth("admin", pass)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	const js, pw = "application/json", "correct horse"
	for _, c := range []struct {
		name                              string
		method, host, origin, ctype, pass string
		want                              int
	}{
		{"valid", "GET", "", "", "", pw, 200},
		{"no password", "GET", "", "", "", "", 401},
		{"wrong password", "GET", "", "", "", "nope", 401},
		{"DNS rebinding", "GET", "evil.example", "", "", pw, 421},
		{"allowed name", "GET", "lab.lan:8080", "", "", pw, 200},
		{"cross-site write", "POST", "", "http://evil.example", js, pw, 403},
		{"form post", "POST", "", "", "text/plain", pw, 415},
		{"same origin", "POST", "lab.lan", "http://lab.lan", js, pw, 200},
	} {
		if got := try(c.method, c.host, c.origin, c.ctype, c.pass); got != c.want {
			t.Errorf("%s: HTTP %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSettingsAndConfig(t *testing.T) {
	r := newRig(t, config{})
	if c := r.call(t, "PUT", "/api/settings", map[string]any{"disk_pct": 80}, nil); c != 200 {
		t.Fatalf("HTTP %d", c)
	}
	if s, _ := r.store.settings(); s.DiskPct != 80 || s.CPUPct != 90 {
		t.Fatalf("partial update lost values: %+v", s)
	}
	for _, bad := range []map[string]any{{"cpu_pct": 400}, {"webhook_url": "ftp://x"}, {"webhook_format": "fax"}, {"unknown": 1}} {
		if c := r.call(t, "PUT", "/api/settings", bad, nil); c != 400 {
			t.Errorf("%v: HTTP %d", bad, c)
		}
	}
	t.Setenv("LAB_SHARED_TOKEN", testToken)
	t.Setenv("LAB_HTTP_ADDR", "0.0.0.0:8080")
	if _, err := loadConfig(); err == nil {
		t.Error("the dashboard can be exposed without a password")
	}
	t.Setenv("LAB_DASHBOARD_PASSWORD", "long enough")
	if _, err := loadConfig(); err != nil {
		t.Error(err)
	}
}
