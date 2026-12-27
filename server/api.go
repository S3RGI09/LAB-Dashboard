package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

var allowedDiagnostics = map[string]bool{
	"status": true, "memory": true, "disk": true, "processes": true, "ports": true,
	"services": true, "network": true, "neighbors": true, "ping": true, "traceroute": true,
}

// Range name -> span and averaging bucket (at most ~400 points each).
var ranges = map[string][2]time.Duration{
	"1h": {time.Hour, 10 * time.Second}, "6h": {6 * time.Hour, time.Minute}, "24h": {24 * time.Hour, 4 * time.Minute},
	"7d": {7 * 24 * time.Hour, 30 * time.Minute}, "30d": {30 * 24 * time.Hour, 2 * time.Hour},
}

type badRequest struct{ error }

type api struct {
	cfg      config
	store    *store
	hub      *hub
	monitors *monitors
	alerts   *alerter
	started  time.Time
}

type handlerFunc func(w http.ResponseWriter, r *http.Request) (any, error)

func (a *api) handler(web fs.FS) http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, f handlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			v, err := f(w, r)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, v)
		})
	}
	handle("GET /api/health", a.health)
	handle("GET /api/agents", func(http.ResponseWriter, *http.Request) (any, error) { return a.hub.snapshot(), nil })
	handle("PATCH /api/agents/{id}", a.updateAgent)
	handle("DELETE /api/agents/{id}", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return okBody, a.hub.remove(r.PathValue("id"))
	})
	handle("GET /api/agents/{id}/history", a.history)
	handle("GET /api/agents/{id}/diagnostics", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return a.store.recentDiagnostics(r.PathValue("id"), 12)
	})
	handle("POST /api/agents/{id}/diagnostics", a.runDiagnostic)
	handle("GET /api/diagnostics/{id}", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return a.store.diagnostic(r.PathValue("id"))
	})
	handle("GET /api/monitors", func(http.ResponseWriter, *http.Request) (any, error) { return a.monitors.detailed() })
	handle("POST /api/monitors", a.saveMonitor)
	handle("PUT /api/monitors/{id}", a.saveMonitor)
	handle("DELETE /api/monitors/{id}", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			return nil, errNotFound
		}
		return okBody, a.monitors.remove(id)
	})
	handle("GET /api/alerts", func(http.ResponseWriter, *http.Request) (any, error) { return a.store.alerts(false, 50) })
	handle("GET /api/settings", a.getSettings)
	handle("PUT /api/settings", a.putSettings)
	handle("POST /api/settings/test", a.testNotification)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, errNotFound) })
	mux.Handle("/", http.FileServerFS(web))
	return a.guard(mux)
}

var okBody = map[string]bool{"ok": true}

// guard applies the checks every request must pass: known Host (DNS
// rebinding), same origin for writes (CSRF), and the optional password.
func (a *api) guard(next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(a.cfg.Password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Printf("Panic serving %s: %v\n%s", r.URL.Path, v, debug.Stack())
				writeError(w, errors.New("panic"))
			}
		}()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		if !a.hostAllowed(r.Host) {
			http.Error(w, "unknown host name; add it to LAB_ALLOWED_HOSTS", http.StatusMisdirectedRequest)
			return
		}
		if a.cfg.Password != "" {
			_, pass, _ := r.BasicAuth()
			got := sha256.Sum256([]byte(pass))
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				if pass != "" {
					time.Sleep(500 * time.Millisecond) // slow down guessing
				}
				h.Set("WWW-Authenticate", `Basic realm="LAB Control Center"`)
				http.Error(w, "password required", http.StatusUnauthorized)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					http.Error(w, "cross-origin request refused", http.StatusForbidden)
					return
				}
			}
			// Browsers cannot send this type cross-origin without a preflight.
			if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
				http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	for _, h := range a.cfg.AllowedHosts {
		if h == host {
			return true
		}
	}
	return false
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return badRequest{errors.New("invalid request body")}
	}
	return nil
}

func (a *api) health(http.ResponseWriter, *http.Request) (any, error) {
	if err := a.store.db.Ping(); err != nil {
		return nil, err
	}
	return map[string]any{"status": "ok", "version": version, "uptime_s": int(time.Since(a.started).Seconds())}, nil
}

func (a *api) updateAgent(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Alias  *string `json:"alias"`
		Notes  *string `json:"notes"`
		Alerts *bool   `json:"alerts"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	return a.hub.update(r.PathValue("id"), in.Alias, in.Notes, in.Alerts)
}

func (a *api) history(_ http.ResponseWriter, r *http.Request) (any, error) {
	name := r.URL.Query().Get("range")
	if name == "" {
		name = "1h"
	}
	v, ok := ranges[name]
	if !ok {
		return nil, badRequest{errors.New("range must be 1h, 6h, 24h, 7d or 30d")}
	}
	now := time.Now()
	points, err := a.store.history(r.PathValue("id"), now.Add(-v[0]).UnixMilli(), v[1].Milliseconds())
	if err != nil {
		return nil, err
	}
	return map[string]any{"from": now.Add(-v[0]).UnixMilli(), "to": now.UnixMilli(), "bucket_ms": v[1].Milliseconds(), "points": points}, nil
}

func (a *api) runDiagnostic(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := decode(w, r, &in); err != nil {
		return nil, err
	}
	if !allowedDiagnostics[in.Action] {
		return nil, badRequest{errors.New("unsupported diagnostic action")}
	}
	if in.Action == "ping" || in.Action == "traceroute" {
		if in.Target = strings.TrimSpace(in.Target); !validHost(in.Target) {
			return nil, badRequest{errors.New("enter a hostname or IPv4 address as the target")}
		}
	} else {
		in.Target = ""
	}
	return a.hub.enqueue(r.PathValue("id"), in.Action, in.Target)
}

func (a *api) saveMonitor(w http.ResponseWriter, r *http.Request) (any, error) {
	var m Monitor
	if err := decode(w, r, &m); err != nil {
		return nil, err
	}
	m.ID = 0
	if raw := r.PathValue("id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 1 {
			return nil, errNotFound
		}
		m.ID = id
	}
	return a.monitors.save(m)
}

func (a *api) getSettings(http.ResponseWriter, *http.Request) (any, error) {
	s, delivery := a.alerts.settings()
	return map[string]any{"settings": s, "delivery_error": delivery}, nil
}

func (a *api) putSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	s, _ := a.alerts.settings()
	if err := decode(w, r, &s); err != nil {
		return nil, err
	}
	return okBody, a.alerts.setSettings(s)
}

func (a *api) testNotification(_ http.ResponseWriter, r *http.Request) (any, error) {
	s, _ := a.alerts.settings()
	if s.WebhookURL == "" {
		return nil, badRequest{errors.New("save a notification URL first")}
	}
	n := notification{Event: "test", Subject: "LAB Control Center", Severity: "info", Message: "Test notification", Time: time.Now().Format(time.RFC3339)}
	if err := deliver(r.Context(), s, n); err != nil {
		return nil, badRequest{err}
	}
	return okBody, nil
}

func writeError(w http.ResponseWriter, err error) {
	code, msg := http.StatusInternalServerError, "internal error; see the server log"
	var bad badRequest
	switch {
	case errors.As(err, &bad):
		code, msg = http.StatusBadRequest, bad.Error()
	case errors.Is(err, errNotFound), errors.Is(err, sql.ErrNoRows):
		code, msg = http.StatusNotFound, "not found"
	case errors.Is(err, errOffline), errors.Is(err, errOnline):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, errBusy):
		code, msg = http.StatusTooManyRequests, err.Error()
	default:
		log.Printf("API error: %v", err)
	}
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("Encode response: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
