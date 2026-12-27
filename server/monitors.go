package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const checkTimeout = 10 * time.Second

// Monitor is an agentless check run from the server.
type Monitor struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // http, tcp, ping
	Target    string `json:"target"`
	IntervalS int    `json:"interval_s"`
	Enabled   bool   `json:"enabled"`
	Insecure  bool   `json:"insecure"` // accept self-signed certificates
}

type Check struct {
	TS        int64   `json:"ts"`
	OK        bool    `json:"ok"`
	LatencyMS float64 `json:"latency_ms"`
	Error     string  `json:"error"`
}

type monitorState struct {
	Monitor
	last       *Check
	fails      int
	certExpiry *time.Time
	cancel     context.CancelFunc
	up24, up7  *float64 // cached: computing them scans a week of checks
	uptimeAt   time.Time
}

// MonitorView is what the API and the alerter see.
type MonitorView struct {
	Monitor
	Status     string   `json:"status"` // up, down, pending, paused
	Fails      int      `json:"fails"`
	Last       *Check   `json:"last"`
	CertExpiry *int64   `json:"cert_expiry"`
	Uptime24h  *float64 `json:"uptime_24h"`
	Uptime7d   *float64 `json:"uptime_7d"`
	Recent     []Check  `json:"recent"`
}

type monitors struct {
	store *store
	mu    sync.Mutex
	items map[int64]*monitorState
	order []int64
	ctx   context.Context
	wg    sync.WaitGroup
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)

func validHost(h string) bool { return hostPattern.MatchString(h) }

func (m *Monitor) validate() error {
	m.Name, m.Target = strings.TrimSpace(m.Name), strings.TrimSpace(m.Target)
	if len(m.Target) > 500 {
		return errors.New("the target is too long")
	}
	switch m.Kind {
	case "http":
		u, err := url.Parse(m.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return errors.New("enter a full URL such as https://192.168.1.10:8006")
		}
	case "tcp":
		host, port, err := net.SplitHostPort(m.Target)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || n < 1 || n > 65535 || (!validHost(host) && net.ParseIP(host) == nil) {
			return errors.New("enter host:port, such as 192.168.1.10:22")
		}
	case "ping":
		if !validHost(m.Target) && net.ParseIP(m.Target) == nil {
			return errors.New("enter a hostname or IP address")
		}
	default:
		return errors.New("the check type must be http, tcp or ping")
	}
	if m.Name == "" {
		m.Name = m.Target
	}
	m.Name = clip(m.Name, 80)
	if m.IntervalS < 10 || m.IntervalS > 86400 {
		return errors.New("the interval must be between 10 seconds and 24 hours")
	}
	return nil
}

func newMonitors(st *store) (*monitors, error) {
	list, err := st.monitors()
	if err != nil {
		return nil, err
	}
	m := &monitors{store: st, items: map[int64]*monitorState{}}
	for _, x := range list {
		m.items[x.ID] = &monitorState{Monitor: x}
		m.order = append(m.order, x.ID)
	}
	return m, nil
}

func (m *monitors) start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	for _, id := range m.order {
		m.launch(m.items[id])
	}
}

func (m *monitors) wait() { m.wg.Wait() }

// launch starts the check loop. The caller holds m.mu.
func (m *monitors) launch(s *monitorState) {
	if !s.Enabled || m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	s.cancel = cancel
	cfg := s.Monitor
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, expiry := runCheck(ctx, cfg)
			if ctx.Err() != nil {
				return // interrupted, so the result means nothing
			}
			wait := time.Duration(cfg.IntervalS) * time.Second
			m.mu.Lock()
			if m.items[cfg.ID] != s || ctx.Err() != nil {
				m.mu.Unlock()
				return
			}
			s.last, s.certExpiry = &c, expiry
			if c.OK {
				s.fails = 0
			} else {
				s.fails++
				if s.fails == 1 {
					wait = min(wait, 15*time.Second) // confirm a failure quickly
				}
			}
			err := m.store.addCheck(cfg.ID, c)
			m.mu.Unlock()
			if err != nil {
				log.Printf("Save check result: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
}

func runCheck(parent context.Context, m Monitor) (Check, *time.Time) {
	ctx, cancel := context.WithTimeout(parent, checkTimeout)
	defer cancel()
	start := time.Now()
	c := Check{TS: start.UnixMilli()}
	var err error
	var expiry *time.Time
	var latency *float64
	switch m.Kind {
	case "http":
		expiry, err = checkHTTP(ctx, m)
	case "tcp":
		var conn net.Conn
		if conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", m.Target); err == nil {
			conn.Close()
		}
	case "ping":
		latency, err = checkPing(ctx, m.Target)
	default:
		err = errors.New("unknown check type")
	}
	c.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	if latency != nil {
		c.LatencyMS = *latency
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("no response within %s", checkTimeout)
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL, which is already on screen
		}
		c.Error = clip(err.Error(), 300)
	}
	c.OK = err == nil
	return c, expiry
}

func checkHTTP(ctx context.Context, m Monitor) (*time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LAB-Control-Center/"+version)
	tr := &http.Transport{
		DisableKeepAlives: true, // test a real connection every time
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: m.Insecure},
	}
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var expiry *time.Time
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 && !m.Insecure {
		expiry = &res.TLS.PeerCertificates[0].NotAfter
	}
	if res.StatusCode >= 400 {
		return expiry, fmt.Errorf("HTTP %s", res.Status)
	}
	return expiry, nil
}

var pingTime = regexp.MustCompile(`time[=<]([\d.]+)`)

func checkPing(ctx context.Context, target string) (*float64, error) {
	cmd := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", "3", "--", target)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C") // the output is parsed
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return nil, err // ping is not installed
		}
		if exit.ExitCode() == 1 {
			return nil, errors.New("no reply")
		}
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	if g := pingTime.FindSubmatch(out); g != nil {
		if v, err := strconv.ParseFloat(string(g[1]), 64); err == nil {
			return &v, nil
		}
	}
	return nil, nil
}

func (m *monitors) save(x Monitor) (Monitor, error) {
	if err := x.validate(); err != nil {
		return x, badRequest{err}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.items[x.ID]
	if x.ID != 0 && old == nil {
		return x, errNotFound
	}
	if x.ID == 0 && len(m.items) >= 200 {
		return x, badRequest{errors.New("the limit of 200 checks has been reached")}
	}
	id, err := m.store.saveMonitor(x)
	if err != nil {
		return x, err
	}
	x.ID = id
	if old == nil {
		m.order = append(m.order, id)
	} else if old.cancel != nil {
		old.cancel()
	}
	s := &monitorState{Monitor: x}
	m.items[id] = s
	m.launch(s)
	return x, nil
}

func (m *monitors) remove(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.items[id]
	if s == nil {
		return errNotFound
	}
	if err := m.store.deleteMonitor(id); err != nil {
		return err
	}
	if s.cancel != nil {
		s.cancel()
	}
	delete(m.items, id)
	for i, v := range m.order {
		if v == id {
			m.order = append(m.order[:i:i], m.order[i+1:]...)
			break
		}
	}
	return nil
}

func (m *monitors) snapshot() []MonitorView {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]MonitorView, 0, len(m.order))
	for _, id := range m.order {
		s := m.items[id]
		v := MonitorView{Monitor: s.Monitor, Fails: s.fails, Last: s.last, Recent: []Check{}}
		switch {
		case !s.Enabled:
			v.Status = "paused"
		case s.last == nil:
			v.Status = "pending"
		case s.last.OK:
			v.Status = "up"
		default:
			v.Status = "down"
		}
		if s.certExpiry != nil {
			t := s.certExpiry.UnixMilli()
			v.CertExpiry = &t
		}
		out = append(out, v)
	}
	return out
}

// detailed adds stored history to the snapshot.
func (m *monitors) detailed() ([]MonitorView, error) {
	out := m.snapshot()
	now := time.Now()
	for i := range out {
		v := &out[i]
		var err error
		if v.Recent, err = m.store.recentChecks(v.ID, 40); err != nil {
			return nil, err
		}
		m.mu.Lock()
		s := m.items[v.ID]
		fresh := s != nil && now.Sub(s.uptimeAt) < time.Minute
		if fresh {
			v.Uptime24h, v.Uptime7d = s.up24, s.up7
		}
		m.mu.Unlock()
		if fresh {
			continue
		}
		if v.Uptime24h, err = m.store.uptime(v.ID, now.Add(-24*time.Hour).UnixMilli()); err != nil {
			return nil, err
		}
		if v.Uptime7d, err = m.store.uptime(v.ID, now.AddDate(0, 0, -7).UnixMilli()); err != nil {
			return nil, err
		}
		if s != nil && v.Uptime24h != nil {
			m.mu.Lock()
			s.up24, s.up7, s.uptimeAt = v.Uptime24h, v.Uptime7d, now
			m.mu.Unlock()
		}
	}
	return out, nil
}
