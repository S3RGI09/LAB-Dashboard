package main

import (
	"bufio"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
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
	discoveryPort  = 39001
	defaultTCPPort = 9000
	maxMessageSize = 4096
)

type Agent struct {
	ID         string    `json:"id"`
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	RemoteAddr string    `json:"remote_addr"`
	Status     string    `json:"status"`
	LastSeen   time.Time `json:"last_seen"`
	FirstSeen  time.Time `json:"first_seen"`
}
type Message struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Token    string `json:"token"`
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
}
type Server struct {
	db      *sql.DB
	mu      sync.RWMutex
	agents  map[string]Agent
	tcpPort int
	token   string
}

func main() {
	token := os.Getenv("LAB_SHARED_TOKEN")
	if len(token) < 24 {
		log.Fatal("Set LAB_SHARED_TOKEN to a random secret of at least 24 characters")
	}
	tcpPort := envInt("LAB_TCP_PORT", defaultTCPPort)
	listenAddr := env("LAB_LISTEN_ADDR", "0.0.0.0:"+strconv.Itoa(tcpPort))
	dbPath := env("LAB_DB_PATH", "lab-control-center.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil && filepath.Dir(dbPath) != "." {
		log.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS agents (
	 id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL,
	 remote_addr TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL)`); err != nil {
		log.Fatal(err)
	}
	s := &Server{db: db, agents: make(map[string]Agent), tcpPort: tcpPort, token: token}
	if err := s.loadAgents(); err != nil {
		log.Fatal(err)
	}
	go s.discoveryBroadcaster()
	go s.markOfflineLoop()
	go s.tcpListener(listenAddr)
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.Dir("server/web")))
	mux.HandleFunc("/api/agents", s.handleAgents)
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"status": "ok", "version": "0.3.1"})
	})
	httpAddr := env("LAB_HTTP_ADDR", "127.0.0.1:8080")
	log.Printf("LAB Control Center v0.3.1")
	log.Printf("Dashboard: http://%s", httpAddr)
	log.Printf("TCP agent listener: %s", listenAddr)
	log.Printf("LAN discovery: UDP %d", discoveryPort)
	log.Fatal(http.ListenAndServe(httpAddr, securityHeaders(mux)))
}

func (s *Server) loadAgents() error {
	rows, err := s.db.Query(`SELECT id,hostname,os,arch,remote_addr,first_seen,last_seen FROM agents`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a Agent
		var first, last string
		if err := rows.Scan(&a.ID, &a.Hostname, &a.OS, &a.Arch, &a.RemoteAddr, &first, &last); err != nil {
			return err
		}
		a.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
		a.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
		a.Status = "offline"
		s.agents[a.ID] = a
	}
	return rows.Err()
}
func (s *Server) tcpListener(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("TCP listener: %v", err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("Accept: %v", err)
			continue
		}
		go s.handleAgent(c)
	}
}
func (s *Server) handleAgent(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	reader := bufio.NewReaderSize(conn, maxMessageSize)
	for {
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return
		}
		if len(line) > maxMessageSize {
			return
		}
		var m Message
		if json.Unmarshal(line, &m) != nil {
			return
		}
		if len(m.ID) < 1 || len(m.ID) > 80 || strings.ContainsAny(m.ID, "\r\n") {
			return
		}
		if subtle.ConstantTimeCompare([]byte(m.Token), []byte(s.token)) != 1 {
			log.Printf("Rejected unauthenticated agent from %s", remote)
			return
		}
		now := time.Now().UTC()
		switch m.Type {
		case "REGISTER":
			if len(m.Hostname) > 255 || len(m.OS) > 80 || len(m.Arch) > 80 {
				return
			}
			s.mu.Lock()
			old, exists := s.agents[m.ID]
			first := now
			if exists {
				first = old.FirstSeen
			}
			a := Agent{ID: m.ID, Hostname: m.Hostname, OS: m.OS, Arch: m.Arch, RemoteAddr: remote, Status: "online", LastSeen: now, FirstSeen: first}
			s.agents[m.ID] = a
			s.mu.Unlock()
			_, err = s.db.Exec(`INSERT INTO agents(id,hostname,os,arch,remote_addr,first_seen,last_seen) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname,os=excluded.os,arch=excluded.arch,remote_addr=excluded.remote_addr,last_seen=excluded.last_seen`, a.ID, a.Hostname, a.OS, a.Arch, a.RemoteAddr, a.FirstSeen.Format(time.RFC3339Nano), a.LastSeen.Format(time.RFC3339Nano))
			if err != nil {
				log.Printf("Database write: %v", err)
				return
			}
			log.Printf("Agent registered: %s (%s)", a.ID, remote)
			if writeReply(conn, "REGISTER_ACK") != nil {
				return
			}
		case "HEARTBEAT":
			s.mu.Lock()
			a, ok := s.agents[m.ID]
			if ok {
				a.Status = "online"
				a.LastSeen = now
				a.RemoteAddr = remote
				s.agents[m.ID] = a
			}
			s.mu.Unlock()
			if !ok {
				_ = writeReply(conn, "ERROR")
				return
			}
			if _, err = s.db.Exec(`UPDATE agents SET remote_addr=?,last_seen=? WHERE id=?`, remote, now.Format(time.RFC3339Nano), m.ID); err != nil {
				return
			}
			if writeReply(conn, "HEARTBEAT_ACK") != nil {
				return
			}
		default:
			return
		}
	}
}
func writeReply(c net.Conn, typ string) error {
	b, _ := json.Marshal(map[string]string{"type": typ})
	b = append(b, '\n')
	_, err := c.Write(b)
	return err
}
func (s *Server) discoveryBroadcaster() {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		log.Printf("Discovery disabled: %v", err)
		return
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err == nil {
		_ = raw.Control(func(fd uintptr) {
			e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			if e != nil {
				log.Printf("Enable broadcast: %v", e)
			}
		})
	}
	dest := &net.UDPAddr{IP: net.IPv4bcast, Port: discoveryPort}
	payload := []byte(fmt.Sprintf("LABC2_DISCOVERY:%d", s.tcpPort))
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		if _, err := conn.WriteToUDP(payload, dest); err != nil {
			log.Printf("Discovery broadcast: %v", err)
		}
		<-ticker.C
	}
}
func (s *Server) markOfflineLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for now := range t.C {
		cutoff := now.UTC().Add(-35 * time.Second)
		s.mu.Lock()
		for id, a := range s.agents {
			if a.LastSeen.Before(cutoff) {
				a.Status = "offline"
				s.agents[id] = a
			}
		}
		s.mu.Unlock()
	}
}
func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	out := make([]Agent, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, a)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, out)
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}
func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
func envInt(k string, fallback int) int {
	v := os.Getenv(k)
	if v == "" {
		return fallback
	}
	n, e := strconv.Atoi(v)
	if e != nil || n < 1 || n > 65535 {
		log.Printf("Invalid %s; using default", k)
		return fallback
	}
	return n
}
