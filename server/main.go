// LAB Control Center: LAN device monitoring, service checks and alerts.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

//go:embed web
var webFiles embed.FS

type config struct {
	Token         string
	ListenAddr    string // agent TCP listener
	HTTPAddr      string
	DBPath        string
	Password      string // optional dashboard password (HTTP basic auth)
	AllowedHosts  []string
	RetentionDays int
	Discovery     bool
}

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Configuration: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
	log.Print("Stopped cleanly")
}

func loadConfig() (config, error) {
	c := config{
		Token:         strings.TrimSpace(os.Getenv("LAB_SHARED_TOKEN")),
		HTTPAddr:      env("LAB_HTTP_ADDR", "127.0.0.1:8080"),
		DBPath:        env("LAB_DB_PATH", "lab-control-center.db"),
		Password:      os.Getenv("LAB_DASHBOARD_PASSWORD"),
		RetentionDays: 30,
		Discovery:     env("LAB_DISCOVERY", "1") != "0",
	}
	if c.Token == "" {
		if path := os.Getenv("LAB_TOKEN_FILE"); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				return c, fmt.Errorf("LAB_TOKEN_FILE: %w", err)
			}
			c.Token = strings.TrimSpace(string(b))
		}
	}
	if len(c.Token) < 24 {
		return c, errors.New("set LAB_SHARED_TOKEN (or LAB_TOKEN_FILE) to a random secret of at least 24 characters")
	}
	port, err := envInt("LAB_TCP_PORT", 9000, 1, 65535)
	if err != nil {
		return c, err
	}
	c.ListenAddr = env("LAB_LISTEN_ADDR", "0.0.0.0:"+strconv.Itoa(port))
	if c.RetentionDays, err = envInt("LAB_RETENTION_DAYS", 30, 1, 3650); err != nil {
		return c, err
	}
	for _, h := range strings.Split(os.Getenv("LAB_ALLOWED_HOSTS"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.AllowedHosts = append(c.AllowedHosts, h)
		}
	}
	host, _, err := net.SplitHostPort(c.HTTPAddr)
	if err != nil {
		return c, fmt.Errorf("LAB_HTTP_ADDR: %w", err)
	}
	// The dashboard exposes the whole inventory, so never serve it openly.
	if !isLoopback(host) && len(c.Password) < 8 {
		return c, errors.New("LAB_HTTP_ADDR is not loopback: set LAB_DASHBOARD_PASSWORD (8+ characters) to expose the dashboard")
	}
	return c, nil
}

func run(parent context.Context, cfg config) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	st, err := openStore(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()

	hub, err := newHub(st, cfg.Token)
	if err != nil {
		return fmt.Errorf("load devices: %w", err)
	}
	mon, err := newMonitors(st)
	if err != nil {
		return fmt.Errorf("load monitors: %w", err)
	}
	al, err := newAlerter(st, hub, mon)
	if err != nil {
		return fmt.Errorf("load alerts: %w", err)
	}

	// Bind both ports before starting anything, so a conflict is a clear error.
	agentLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("agent listener: %w", err)
	}
	defer agentLn.Close()
	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("dashboard listener: %w", err)
	}
	web, err := fs.Sub(webFiles, "web")
	if err != nil {
		return err
	}
	api := &api{cfg: cfg, store: st, hub: hub, monitors: mon, alerts: al, started: time.Now()}
	srv := &http.Server{
		Handler:           api.handler(web),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}

	hubDone := make(chan struct{})
	go func() { defer close(hubDone); hub.serve(ctx, agentLn) }()
	go hub.expireLoop(ctx)
	if cfg.Discovery {
		go broadcastDiscovery(ctx, cfg.Token, agentLn.Addr().(*net.TCPAddr).Port)
	}
	mon.start(ctx)
	go al.run(ctx)
	go st.pruneLoop(ctx, cfg.RetentionDays)

	httpErr := make(chan error, 1)
	go func() { httpErr <- srv.Serve(httpLn) }()
	log.Printf("LAB Control Center v%s", version)
	log.Printf("Dashboard: http://%s", httpLn.Addr())
	log.Printf("Agent listener: %s (discovery: %v)", agentLn.Addr(), cfg.Discovery)

	select {
	case err = <-httpErr:
	case <-ctx.Done():
		err = nil
	}
	cancel()
	shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	_ = srv.Shutdown(shutdown)
	<-hubDone
	mon.wait()
	return err
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback, min, max int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be a number between %d and %d", key, min, max)
	}
	return n, nil
}
