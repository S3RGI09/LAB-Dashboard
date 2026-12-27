package main

import (
	"context"
	"errors"
	"log"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	agentReadTimeout  = 20 * time.Second // agents send a heartbeat every 5s
	sampleEvery       = 10 * time.Second // how often a heartbeat is stored
	diagnosticTimeout = 60 * time.Second // agents abort a check after 45s
	maxQueued         = 8
	maxConns          = 512
	maxHandshakes     = 64
)

type Disk struct {
	Mount string `json:"mount"`
	Total int64  `json:"total"` // MiB
	Used  int64  `json:"used"`
}

// Metrics is the latest state reported by an agent. Sizes are MiB.
type Metrics struct {
	TS        int64    `json:"ts"`
	CPU       float64  `json:"cpu"`
	Cores     int      `json:"cores"`
	Load1     float64  `json:"load1"`
	MemTotal  int64    `json:"mem_total"`
	MemUsed   int64    `json:"mem_used"`
	DiskTotal int64    `json:"disk_total"`
	DiskUsed  int64    `json:"disk_used"`
	Disks     []Disk   `json:"disks"`
	NetRX     int64    `json:"net_rx"`
	NetTX     int64    `json:"net_tx"`
	RXRate    *float64 `json:"rx_rate"`
	TXRate    *float64 `json:"tx_rate"`
	Temp      *float64 `json:"temp"`
	Uptime    float64  `json:"uptime"`
}

type Device struct {
	ID           string   `json:"id"`
	Hostname     string   `json:"hostname"`
	Alias        string   `json:"alias"`
	Notes        string   `json:"notes"`
	Alerts       bool     `json:"alerts"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	AgentVersion string   `json:"agent_version"`
	RemoteAddr   string   `json:"remote_addr"`
	FirstSeen    int64    `json:"first_seen"`
	LastSeen     int64    `json:"last_seen"`
	Status       string   `json:"status"`
	Metrics      *Metrics `json:"metrics,omitempty"`
}

func (d Device) label() string {
	if d.Alias != "" {
		return d.Alias
	}
	return d.Hostname
}

type Diagnostic struct {
	ID          string `json:"id"`
	DeviceID    string `json:"device_id"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	Status      string `json:"status"` // queued, running, complete, failed
	Output      string `json:"output"`
	CreatedAt   int64  `json:"created_at"`
	CompletedAt *int64 `json:"completed_at"`
}

type agentFrame struct {
	Type      string `json:"type"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
	RequestID string `json:"request_id"`
	Output    string `json:"output"`
	Failed    bool   `json:"failed"`
	Metrics
}

type serverFrame struct {
	Type      string `json:"type"`
	Action    string `json:"action,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Target    string `json:"target,omitempty"`
}

type deviceState struct {
	Device
	sess       *session
	lastStored int64
	active     *Diagnostic
	activeAt   time.Time
	queue      []Diagnostic
}

// hub tracks connected agents. mu guards devices and everything inside them;
// network writes always happen outside the lock.
type hub struct {
	store    *store
	token    string
	started  time.Time
	onReboot func(Device)

	mu      sync.Mutex
	devices map[string]*deviceState
	conns   map[net.Conn]struct{}

	logMu   sync.Mutex
	lastLog map[string]time.Time
}

var (
	errNotFound = errors.New("not found")
	errOffline  = errors.New("the device is offline")
	errOnline   = errors.New("the device is online; stop its agent before removing it")
	errBusy     = errors.New("too many checks are already queued for this device")
)

func newHub(st *store, token string) (*hub, error) {
	h := &hub{store: st, token: token, started: time.Now(), devices: map[string]*deviceState{}, conns: map[net.Conn]struct{}{}, lastLog: map[string]time.Time{}}
	list, err := st.devices()
	if err != nil {
		return nil, err
	}
	for _, d := range list {
		d.Status = "offline"
		if host, _, err := net.SplitHostPort(d.RemoteAddr); err == nil {
			d.RemoteAddr = host // v0.6 stored the ephemeral port too
		}
		h.devices[d.ID] = &deviceState{Device: d}
	}
	return h, nil
}

// logLimited logs a repetitive message at most once a minute per key.
func (h *hub) logLimited(key, format string, args ...any) {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	now := time.Now()
	if now.Sub(h.lastLog[key]) < time.Minute {
		return
	}
	if len(h.lastLog) > 1000 {
		clear(h.lastLog)
	}
	h.lastLog[key] = now
	log.Printf(format, args...)
}

func (h *hub) serve(ctx context.Context, ln net.Listener) {
	var wg sync.WaitGroup
	stopWatch := context.AfterFunc(ctx, func() {
		ln.Close()
		h.mu.Lock()
		defer h.mu.Unlock()
		for c := range h.conns {
			c.Close()
		}
	})
	defer stopWatch()
	handshakes := make(chan struct{}, maxHandshakes)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			h.logLimited("accept", "Accept: %v", err)
			time.Sleep(100 * time.Millisecond) // e.g. out of file descriptors
			continue
		}
		h.mu.Lock()
		full := len(h.conns) >= maxConns || ctx.Err() != nil
		if !full {
			h.conns[conn] = struct{}{}
		}
		h.mu.Unlock()
		if full {
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				conn.Close()
				h.mu.Lock()
				delete(h.conns, conn)
				h.mu.Unlock()
			}()
			select {
			case handshakes <- struct{}{}:
			default:
				return
			}
			s, err := acceptSession(conn, h.token)
			<-handshakes
			if err != nil {
				host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				h.logLimited("auth"+host, "Rejected agent connection from %s: %v", host, err)
				return
			}
			h.serveSession(s)
		}()
	}
	wg.Wait()
}

func (h *hub) serveSession(s *session) {
	defer h.detach(s)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(agentReadTimeout))
		var f agentFrame
		if err := s.read(&f); err != nil {
			return
		}
		var err error
		switch f.Type {
		case "REGISTER":
			err = h.register(s, f)
		case "HEARTBEAT":
			if err = h.heartbeat(s, f.Metrics); err == nil {
				err = s.send(serverFrame{Type: "ACK"})
			}
		case "RESULT":
			h.finish(s, f.RequestID, f.Output, f.Failed)
			h.dispatch(s.id)
		default:
			err = errors.New("unknown frame type")
		}
		if err != nil {
			h.logLimited("session"+s.id, "Agent %s: %v", s.id, err)
			return
		}
	}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func (h *hub) register(s *session, f agentFrame) error {
	now := nowMS()
	h.mu.Lock()
	st := h.devices[s.id]
	if st == nil {
		st = &deviceState{Device: Device{ID: s.id, FirstSeen: now, Alerts: true}}
		h.devices[s.id] = st
	}
	old := st.sess
	st.sess = s
	st.Status = "online"
	st.LastSeen = now
	st.Hostname, st.OS, st.Arch, st.AgentVersion = clip(f.Hostname, 255), clip(f.OS, 80), clip(f.Arch, 80), clip(f.Version, 32)
	st.RemoteAddr, _, _ = net.SplitHostPort(s.conn.RemoteAddr().String())
	var dropped []Diagnostic
	if old != nil && old != s {
		dropped = st.abandon("The agent reconnected before this check finished.")
	}
	err := h.store.saveDevice(st.Device)
	name, addr := st.label(), st.RemoteAddr
	h.mu.Unlock()
	if old != nil && old != s {
		old.conn.Close()
		h.logLimited("dup"+s.id, "Agent %s (%s) opened a new connection; replacing the previous one. If this repeats, two machines share an agent-id.", name, s.id)
	}
	h.saveAll(dropped)
	if err != nil {
		h.logLimited("db", "Database write: %v", err) // keep monitoring in memory
	}
	log.Printf("Agent connected: %s (%s)", name, addr)
	return s.send(serverFrame{Type: "ACK"})
}

func (h *hub) heartbeat(s *session, m Metrics) error {
	m.TS = nowMS()
	m.CPU = min(max(m.CPU, 0), 100)
	m.RXRate, m.TXRate = nil, nil
	if len(m.Disks) > 16 {
		m.Disks = m.Disks[:16]
	}
	h.mu.Lock()
	st := h.devices[s.id]
	if st == nil || st.sess != s {
		h.mu.Unlock()
		return errors.New("heartbeat before registration")
	}
	rebooted := false
	if p := st.Metrics; p != nil {
		if sec := float64(m.TS-p.TS) / 1000; sec > 0.5 && m.NetRX >= p.NetRX && m.NetTX >= p.NetTX {
			rx, tx := float64(m.NetRX-p.NetRX)/sec, float64(m.NetTX-p.NetTX)/sec
			m.RXRate, m.TXRate = &rx, &tx
		}
		rebooted = m.Uptime > 0 && m.Uptime < p.Uptime
	}
	st.Metrics = &m // never mutated afterwards, so snapshots may share it
	st.LastSeen = m.TS
	save := m.MemTotal > 0 && m.TS-st.lastStored >= sampleEvery.Milliseconds()
	if save {
		st.lastStored = m.TS
	}
	dev := st.Device
	h.mu.Unlock()
	if save {
		if err := h.store.addSample(s.id, m); err != nil {
			h.logLimited("db", "Database write: %v", err)
		}
	}
	if rebooted && h.onReboot != nil {
		h.onReboot(dev)
	}
	return nil
}

func (h *hub) detach(s *session) {
	h.mu.Lock()
	st := h.devices[s.id]
	if st == nil || st.sess != s {
		h.mu.Unlock()
		return
	}
	st.sess = nil
	st.Status = "offline"
	dropped := st.abandon("The agent disconnected before this check finished.")
	name := st.label()
	h.mu.Unlock()
	h.saveAll(dropped)
	log.Printf("Agent disconnected: %s", name)
}

// abandon fails all outstanding work. The caller holds hub.mu.
func (st *deviceState) abandon(reason string) []Diagnostic {
	list := st.queue
	if st.active != nil {
		list = append([]Diagnostic{*st.active}, list...)
	}
	st.active, st.queue = nil, nil
	now := nowMS()
	for i := range list {
		list[i].Status, list[i].Output, list[i].CompletedAt = "failed", reason, &now
	}
	return list
}

func (h *hub) saveAll(list []Diagnostic) {
	for _, d := range list {
		if err := h.store.saveDiagnostic(d); err != nil {
			h.logLimited("db", "Database write: %v", err)
		}
	}
}

func (h *hub) enqueue(id, action, target string) (Diagnostic, error) {
	d := Diagnostic{ID: randomHex(8), DeviceID: id, Action: action, Target: target, Status: "queued", CreatedAt: nowMS()}
	h.mu.Lock()
	st := h.devices[id]
	var err error
	switch {
	case st == nil:
		err = errNotFound
	case st.sess == nil:
		err = errOffline
	case len(st.queue) >= maxQueued:
		err = errBusy
	default:
		// Saved under the lock so a fast result can never be overwritten.
		if err = h.store.saveDiagnostic(d); err == nil {
			st.queue = append(st.queue, d)
		}
	}
	h.mu.Unlock()
	if err != nil {
		return d, err
	}
	h.dispatch(id)
	return d, nil
}

// dispatch sends the next queued check if the agent is idle.
func (h *hub) dispatch(id string) {
	h.mu.Lock()
	st := h.devices[id]
	if st == nil || st.sess == nil || st.active != nil || len(st.queue) == 0 {
		h.mu.Unlock()
		return
	}
	d := st.queue[0]
	st.queue = st.queue[1:]
	d.Status = "running"
	st.active, st.activeAt = &d, time.Now()
	s := st.sess
	h.mu.Unlock()
	if err := s.send(serverFrame{Type: "RUN", Action: d.Action, RequestID: d.ID, Target: d.Target}); err != nil {
		s.conn.Close() // the reader notices and fails outstanding work
	}
}

func (h *hub) finish(s *session, requestID, output string, failed bool) {
	h.mu.Lock()
	st := h.devices[s.id]
	if st == nil || st.sess != s || st.active == nil || st.active.ID != requestID {
		h.mu.Unlock()
		return // late answer to a check that already timed out
	}
	d := *st.active
	st.active = nil
	h.mu.Unlock()
	now := nowMS()
	d.Status, d.Output, d.CompletedAt = "complete", output, &now
	if failed {
		d.Status = "failed"
	}
	h.saveAll([]Diagnostic{d})
}

func (h *hub) expireLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var expired []Diagnostic
		h.mu.Lock()
		for _, st := range h.devices {
			if st.active != nil && time.Since(st.activeAt) > diagnosticTimeout {
				now := nowMS()
				d := *st.active
				d.Status, d.Output, d.CompletedAt = "failed", "The agent did not answer in time.", &now
				st.active = nil
				expired = append(expired, d)
			}
		}
		h.mu.Unlock()
		h.saveAll(expired)
		for _, d := range expired {
			h.dispatch(d.DeviceID)
		}
	}
}

func (h *hub) snapshot() []Device {
	h.mu.Lock()
	out := make([]Device, 0, len(h.devices))
	for _, st := range h.devices {
		out = append(out, st.Device)
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].label(), out[j].label(); a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (h *hub) update(id string, alias, notes *string, alerts *bool) (Device, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.devices[id]
	if st == nil {
		return Device{}, errNotFound
	}
	d := st.Device
	if alias != nil {
		d.Alias = clip(*alias, 80)
	}
	if notes != nil {
		d.Notes = clip(*notes, 2000)
	}
	if alerts != nil {
		d.Alerts = *alerts
	}
	if err := h.store.saveDevice(d); err != nil {
		return Device{}, err
	}
	st.Device = d
	return d, nil
}

func (h *hub) remove(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.devices[id]
	if st == nil {
		return errNotFound
	}
	if st.sess != nil {
		return errOnline
	}
	if err := h.store.deleteDevice(id); err != nil {
		return err
	}
	delete(h.devices, id)
	return nil
}
