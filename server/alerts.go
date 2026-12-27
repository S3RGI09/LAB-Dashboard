package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Settings are editable from the dashboard. A threshold of 0 disables its rule.
type Settings struct {
	OfflineSec    int     `json:"offline_sec"`
	CPUPct        float64 `json:"cpu_pct"`
	MemPct        float64 `json:"mem_pct"`
	SustainMin    int     `json:"sustain_min"` // how long CPU, memory or temperature must stay high
	DiskPct       float64 `json:"disk_pct"`
	TempC         float64 `json:"temp_c"`
	CertDays      int     `json:"cert_days"`
	WebhookURL    string  `json:"webhook_url"`
	WebhookFormat string  `json:"webhook_format"` // json, ntfy, discord, slack
}

var defaultSettings = Settings{OfflineSec: 90, CPUPct: 90, MemPct: 90, SustainMin: 5, DiskPct: 90, TempC: 85, CertDays: 14, WebhookFormat: "ntfy"}

func (s *Settings) validate() error {
	s.WebhookURL = strings.TrimSpace(s.WebhookURL)
	for _, p := range []float64{s.CPUPct, s.MemPct, s.DiskPct} {
		if p < 0 || p > 100 {
			return errors.New("percentages must be between 0 and 100")
		}
	}
	if s.OfflineSec != 0 && (s.OfflineSec < 30 || s.OfflineSec > 86400) {
		return errors.New("the offline delay must be 0 (off) or between 30 and 86400 seconds")
	}
	if s.SustainMin < 0 || s.SustainMin > 1440 || s.TempC < 0 || s.TempC > 150 || s.CertDays < 0 || s.CertDays > 365 {
		return errors.New("a threshold is out of range")
	}
	switch s.WebhookFormat {
	case "json", "ntfy", "discord", "slack":
	default:
		return errors.New("unknown notification format")
	}
	if s.WebhookURL != "" {
		u, err := url.Parse(s.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("the notification URL must start with http:// or https://")
		}
	}
	return nil
}

type Alert struct {
	ID       int64  `json:"id"`
	Key      string `json:"key"`
	Subject  string `json:"subject"`
	Severity string `json:"severity"` // critical, warning, info
	Message  string `json:"message"`
	OpenedAt int64  `json:"opened_at"`
	ClosedAt *int64 `json:"closed_at"`
}

// condition is the current truth about one alert key.
type condition struct {
	active   bool
	hold     time.Duration // how long it must stay active before alerting
	subject  string
	severity string
	message  string
}

type notification struct {
	Event    string `json:"event"` // opened, resolved, info, test
	Subject  string `json:"subject"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Time     string `json:"time"`
}

type alerter struct {
	store *store
	hub   *hub
	mon   *monitors
	queue chan notification

	mu       sync.Mutex
	cfg      Settings
	open     map[string]Alert
	since    map[string]time.Time
	delivery string // last delivery error, empty when healthy
}

func newAlerter(st *store, h *hub, m *monitors) (*alerter, error) {
	cfg, err := st.settings()
	if err != nil {
		return nil, err
	}
	list, err := st.alerts(true, 10000)
	if err != nil {
		return nil, err
	}
	a := &alerter{store: st, hub: h, mon: m, cfg: cfg, queue: make(chan notification, 128), open: map[string]Alert{}, since: map[string]time.Time{}}
	for _, x := range list {
		a.open[x.Key] = x
	}
	h.onReboot = a.reboot
	return a, nil
}

func (a *alerter) run(ctx context.Context) {
	go a.deliverLoop(ctx)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			a.evaluate(now, a.hub.snapshot(), a.mon.snapshot())
		}
	}
}

func pct(used, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return 100 * float64(used) / float64(total)
}

// evaluate opens and closes alerts. Keys missing from conds belong to things
// that were removed, muted or disabled and close silently; keys under a
// "keep" prefix have no fresh data and stay as they are.
func (a *alerter) evaluate(now time.Time, devices []Device, mons []MonitorView) {
	a.mu.Lock()
	defer a.mu.Unlock()
	conds, keep := a.conditions(now, devices, mons)
	for key, c := range conds {
		cur, isOpen := a.open[key]
		if !c.active {
			delete(a.since, key)
			if isOpen {
				a.close(cur, now, true)
			}
			continue
		}
		if isOpen {
			continue
		}
		first, ok := a.since[key]
		if !ok {
			first = now
			a.since[key] = now
		}
		if now.Sub(first) < c.hold {
			continue
		}
		x := Alert{Key: key, Subject: c.subject, Severity: c.severity, Message: c.message, OpenedAt: now.UnixMilli()}
		id, err := a.store.openAlert(x)
		if err != nil {
			log.Printf("Save alert: %v", err)
			continue // retried on the next tick
		}
		x.ID = id
		a.open[key] = x
		log.Printf("ALERT %s: %s", x.Subject, x.Message)
		a.notify(notification{Event: "opened", Subject: x.Subject, Severity: x.Severity, Message: x.Message})
	}
	kept := func(key string) bool {
		for _, p := range keep {
			if strings.HasPrefix(key, p) {
				return true
			}
		}
		return false
	}
	for key, x := range a.open {
		if _, ok := conds[key]; !ok && !kept(key) {
			a.close(x, now, false)
		}
	}
	for key := range a.since {
		if _, ok := conds[key]; !ok {
			delete(a.since, key)
		}
	}
}

func (a *alerter) close(x Alert, now time.Time, tell bool) {
	if err := a.store.closeAlert(x.ID, now.UnixMilli()); err != nil {
		log.Printf("Close alert: %v", err)
		return
	}
	delete(a.open, x.Key)
	if tell {
		took := now.Sub(time.UnixMilli(x.OpenedAt)).Round(time.Second)
		a.notify(notification{Event: "resolved", Subject: x.Subject, Severity: "info", Message: fmt.Sprintf("Resolved after %s: %s", took, x.Message)})
	}
}

func (a *alerter) conditions(now time.Time, devices []Device, mons []MonitorView) (map[string]condition, []string) {
	cfg := a.cfg
	out := map[string]condition{}
	var keep []string
	sustain := time.Duration(cfg.SustainMin) * time.Minute
	// An open alert needs a clear drop to resolve, so it does not flap.
	above := func(key string, value, limit, margin float64) bool {
		if _, open := a.open[key]; open {
			limit -= margin
		}
		return value >= limit
	}
	for _, d := range devices {
		if !d.Alerts {
			continue
		}
		p := "device:" + d.ID + ":"
		if cfg.OfflineSec > 0 {
			// After a server restart, give agents time to reconnect.
			last := time.UnixMilli(d.LastSeen)
			if last.Before(a.hub.started) {
				last = a.hub.started
			}
			c := condition{subject: d.label(), severity: "critical", message: "Device is offline"}
			if _, open := a.open[p+"offline"]; d.Status != "online" {
				c.active = open || now.Sub(last) >= time.Duration(cfg.OfflineSec)*time.Second
			}
			out[p+"offline"] = c
		}
		if d.Status != "online" || d.Metrics == nil {
			for _, k := range []string{"cpu", "mem", "temp", "disk:"} {
				keep = append(keep, p+k)
			}
			continue
		}
		m := d.Metrics
		if cfg.CPUPct > 0 {
			out[p+"cpu"] = condition{above(p+"cpu", m.CPU, cfg.CPUPct, 5), sustain, d.label(), "warning", fmt.Sprintf("CPU at %.0f%%", m.CPU)}
		}
		if v := pct(m.MemUsed, m.MemTotal); cfg.MemPct > 0 {
			out[p+"mem"] = condition{above(p+"mem", v, cfg.MemPct, 5), sustain, d.label(), "warning", fmt.Sprintf("Memory at %.0f%%", v)}
		}
		if m.Temp != nil && cfg.TempC > 0 {
			out[p+"temp"] = condition{above(p+"temp", *m.Temp, cfg.TempC, 5), sustain, d.label(), "warning", fmt.Sprintf("Temperature at %.0f °C", *m.Temp)}
		}
		if cfg.DiskPct > 0 {
			for _, k := range m.Disks {
				key, v := p+"disk:"+k.Mount, pct(k.Used, k.Total)
				sev := "warning"
				if v >= 97 {
					sev = "critical"
				}
				out[key] = condition{above(key, v, cfg.DiskPct, 1), 0, d.label(), sev,
					fmt.Sprintf("Disk %s at %.0f%% (%.1f GiB free)", k.Mount, v, float64(k.Total-k.Used)/1024)}
			}
		}
	}
	for _, m := range mons {
		if !m.Enabled {
			continue
		}
		p := fmt.Sprintf("monitor:%d:", m.ID)
		if m.Last == nil {
			keep = append(keep, p)
			continue
		}
		_, open := a.open[p+"down"]
		out[p+"down"] = condition{!m.Last.OK && (open || m.Fails >= 2), 0, m.Name, "critical", "Check failed: " + m.Last.Error}
		if m.CertExpiry == nil {
			keep = append(keep, p+"cert")
		} else if cfg.CertDays > 0 {
			left := time.UnixMilli(*m.CertExpiry).Sub(now)
			out[p+"cert"] = condition{left < time.Duration(cfg.CertDays)*24*time.Hour, 0, m.Name, "warning",
				fmt.Sprintf("TLS certificate expires in %.0f days", left.Hours()/24)}
		}
	}
	return out, keep
}

func (a *alerter) reboot(d Device) {
	if !d.Alerts {
		return
	}
	now := nowMS()
	x := Alert{Key: "device:" + d.ID + ":reboot", Subject: d.label(), Severity: "info", Message: "Device rebooted", OpenedAt: now, ClosedAt: &now}
	if _, err := a.store.openAlert(x); err != nil {
		log.Printf("Save alert: %v", err)
	}
	a.notify(notification{Event: "info", Subject: x.Subject, Severity: x.Severity, Message: x.Message})
}

// notify never blocks monitoring; a full queue drops the message.
func (a *alerter) notify(n notification) {
	n.Time = time.Now().Format(time.RFC3339)
	select {
	case a.queue <- n:
	default:
		log.Print("Notification queue is full; dropping a message")
	}
}

func (a *alerter) settings() (Settings, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg, a.delivery
}

func (a *alerter) setSettings(s Settings) error {
	if err := s.validate(); err != nil {
		return badRequest{err}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.store.saveSettings(s); err != nil {
		return err
	}
	a.cfg, a.delivery = s, ""
	return nil
}

func (a *alerter) deliverLoop(ctx context.Context) {
	for {
		var n notification
		select {
		case <-ctx.Done():
			return
		case n = <-a.queue:
		}
		cfg, _ := a.settings()
		if cfg.WebhookURL == "" {
			continue
		}
		var err error
		for _, wait := range []time.Duration{0, 5 * time.Second, 30 * time.Second} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if err = deliver(ctx, cfg, n); err == nil {
				break
			}
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			log.Printf("Notification failed: %v", err)
		}
		a.mu.Lock()
		a.delivery = msg
		a.mu.Unlock()
	}
}

func deliver(ctx context.Context, s Settings, n notification) error {
	icon := map[string]string{"opened": "🔴", "resolved": "🟢", "info": "🔵", "test": "🔔"}[n.Event]
	text := fmt.Sprintf("%s %s — %s", icon, n.Subject, n.Message)
	var body []byte
	contentType := "application/json"
	switch s.WebhookFormat {
	case "ntfy":
		body, contentType = []byte(text), "text/plain; charset=utf-8"
	case "discord":
		body, _ = json.Marshal(map[string]any{"content": clip(text, 1900), "allowed_mentions": map[string]any{"parse": []string{}}})
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": text})
	default:
		body, _ = json.Marshal(n)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid notification URL")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "LAB-Control-Center/"+version)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // webhook URLs contain secrets; keep them out of logs
		}
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 300 {
		return fmt.Errorf("the notification service answered HTTP %d", res.StatusCode)
	}
	return nil
}
