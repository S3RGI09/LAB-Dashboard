package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// store owns SQLite. All timestamps are Unix milliseconds.
type store struct{ db *sql.DB }

const schemaVersion = 1

const schema = `
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL,
  agent_version TEXT NOT NULL DEFAULT '', remote_addr TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  alias TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', alerts INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS samples (
  device_id TEXT NOT NULL, ts INTEGER NOT NULL, cpu REAL NOT NULL,
  mem_total INTEGER NOT NULL, mem_used INTEGER NOT NULL,
  disk_total INTEGER NOT NULL, disk_used INTEGER NOT NULL,
  rx_rate REAL, tx_rate REAL, load1 REAL, temp REAL,
  PRIMARY KEY (device_id, ts)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS diagnostics (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
  status TEXT NOT NULL, output TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, completed_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_diag_device ON diagnostics(device_id, created_at);
CREATE TABLE IF NOT EXISTS monitors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
  interval_s INTEGER NOT NULL, enabled INTEGER NOT NULL, insecure INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS checks (
  monitor_id INTEGER NOT NULL, ts INTEGER NOT NULL, ok INTEGER NOT NULL,
  latency_ms REAL NOT NULL, error TEXT NOT NULL,
  PRIMARY KEY (monitor_id, ts)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks(ts);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, subject TEXT NOT NULL,
  severity TEXT NOT NULL, message TEXT NOT NULL, opened_at INTEGER NOT NULL, closed_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_alerts_opened ON alerts(opened_at);
CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL);
`

func openStore(path string) (*store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create with private permissions: the file can hold a webhook URL.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		log.Printf("Could not restrict database permissions: %v", err)
	}
	dsn := (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath(), RawQuery: url.Values{
		"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(NORMAL)"},
		"_txlock": {"immediate"},
	}.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	s := &store{db}
	if err := s.migrate(path); err != nil {
		db.Close()
		return nil, err
	}
	// Work that was in flight when the server stopped will never complete.
	if _, err := db.Exec(`UPDATE diagnostics SET status='failed', output='The server restarted before this check finished.', completed_at=? WHERE status IN ('queued','running')`, nowMS()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *store) Close() { _ = s.db.Close() }

func (s *store) migrate(path string) error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("%s was created by a newer version (schema %d)", path, v)
	}
	if v == schemaVersion {
		return nil
	}
	var legacy int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('agents','metrics')`).Scan(&legacy); err != nil {
		return err
	}
	if legacy == 2 {
		backup := path + ".v0-backup"
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if _, err := s.db.Exec(`VACUUM INTO ?`, backup); err != nil {
				return fmt.Errorf("back up before migration: %w", err)
			}
			_ = os.Chmod(backup, 0o600)
			log.Printf("Migrating v0.6 database; backup saved to %s", backup)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if legacy == 2 {
		// v0.6 stored RFC3339 text, GiB disks and raw byte counters.
		if _, err := tx.Exec(`
INSERT OR IGNORE INTO devices(id,hostname,os,arch,remote_addr,first_seen,last_seen)
  SELECT id,hostname,os,arch,remote_addr,
    CAST(unixepoch(first_seen,'subsec')*1000 AS INTEGER), CAST(unixepoch(last_seen,'subsec')*1000 AS INTEGER)
  FROM agents WHERE unixepoch(first_seen) IS NOT NULL AND unixepoch(last_seen) IS NOT NULL;
INSERT OR IGNORE INTO samples(device_id,ts,cpu,mem_total,mem_used,disk_total,disk_used,rx_rate,tx_rate)
  SELECT agent_id,t,cpu,mem_total,mem_used,disk_total*1024,disk_used*1024,
    CASE WHEN rx>=prx AND t>pt THEN (rx-prx)*1000.0/(t-pt) END,
    CASE WHEN tx>=ptx AND t>pt THEN (tx-ptx)*1000.0/(t-pt) END
  FROM (SELECT *, LAG(rx) OVER w prx, LAG(tx) OVER w ptx, LAG(t) OVER w pt
        FROM (SELECT *, CAST(unixepoch(ts,'subsec')*1000 AS INTEGER) t FROM metrics WHERE unixepoch(ts) IS NOT NULL)
        WINDOW w AS (PARTITION BY agent_id ORDER BY id));
DROP TABLE metrics; DROP TABLE agents;`); err != nil {
			return fmt.Errorf("migrate v0.6 data: %w", err)
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func nowMS() int64 { return time.Now().UnixMilli() }

func (s *store) pruneLoop(ctx context.Context, days int) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.prune(time.Now().AddDate(0, 0, -days).UnixMilli()); err != nil {
			log.Printf("Prune old data: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *store) prune(cutoff int64) error {
	for _, q := range []string{
		`DELETE FROM samples WHERE ts < ?`,
		`DELETE FROM checks WHERE ts < ?`,
		`DELETE FROM diagnostics WHERE created_at < ?`,
		`DELETE FROM alerts WHERE closed_at IS NOT NULL AND closed_at < ?`,
	} {
		if _, err := s.db.Exec(q, cutoff); err != nil {
			return err
		}
	}
	return nil
}

// ---- devices ----

func (s *store) devices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT id,hostname,os,arch,agent_version,remote_addr,first_seen,last_seen,alias,notes,alerts FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Hostname, &d.OS, &d.Arch, &d.AgentVersion, &d.RemoteAddr, &d.FirstSeen, &d.LastSeen, &d.Alias, &d.Notes, &d.Alerts); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *store) saveDevice(d Device) error {
	_, err := s.db.Exec(`INSERT INTO devices(id,hostname,os,arch,agent_version,remote_addr,first_seen,last_seen,alias,notes,alerts)
VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname,os=excluded.os,arch=excluded.arch,
agent_version=excluded.agent_version,remote_addr=excluded.remote_addr,last_seen=excluded.last_seen,
alias=excluded.alias,notes=excluded.notes,alerts=excluded.alerts`,
		d.ID, d.Hostname, d.OS, d.Arch, d.AgentVersion, d.RemoteAddr, d.FirstSeen, d.LastSeen, d.Alias, d.Notes, d.Alerts)
	return err
}

func (s *store) deleteDevice(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM samples WHERE device_id=?`, `DELETE FROM diagnostics WHERE device_id=?`, `DELETE FROM devices WHERE id=?`} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *store) addSample(id string, m Metrics) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, m.TS, m.CPU, m.MemTotal, m.MemUsed, m.DiskTotal, m.DiskUsed, m.RXRate, m.TXRate, m.Load1, m.Temp); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE devices SET last_seen=? WHERE id=?`, m.TS, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Point is one averaged bucket of device history.
type Point struct {
	TS      int64    `json:"ts"`
	CPU     float64  `json:"cpu"`
	Mem     float64  `json:"mem"`
	Disk    float64  `json:"disk"`
	RX      *float64 `json:"rx"`
	TX      *float64 `json:"tx"`
	Temp    *float64 `json:"temp"`
	CPUPeak float64  `json:"cpu_peak"`
}

func (s *store) history(id string, since, bucket int64) ([]Point, error) {
	rows, err := s.db.Query(`SELECT ts/?1*?1, avg(cpu), avg(100.0*mem_used/max(mem_total,1)), avg(100.0*disk_used/max(disk_total,1)),
avg(rx_rate), avg(tx_rate), avg(temp), max(cpu) FROM samples WHERE device_id=?2 AND ts>=?3 GROUP BY ts/?1 ORDER BY 1`, bucket, id, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Point{}
	for rows.Next() {
		var p Point
		if err := rows.Scan(&p.TS, &p.CPU, &p.Mem, &p.Disk, &p.RX, &p.TX, &p.Temp, &p.CPUPeak); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---- diagnostics ----

func (s *store) saveDiagnostic(d Diagnostic) error {
	_, err := s.db.Exec(`INSERT INTO diagnostics VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,output=excluded.output,completed_at=excluded.completed_at`,
		d.ID, d.DeviceID, d.Action, d.Target, d.Status, d.Output, d.CreatedAt, d.CompletedAt)
	return err
}

const diagCols = `SELECT id,device_id,action,target,status,output,created_at,completed_at FROM diagnostics `

func scanDiagnostic(r interface{ Scan(...any) error }) (d Diagnostic, err error) {
	err = r.Scan(&d.ID, &d.DeviceID, &d.Action, &d.Target, &d.Status, &d.Output, &d.CreatedAt, &d.CompletedAt)
	return
}

func (s *store) diagnostic(id string) (Diagnostic, error) {
	return scanDiagnostic(s.db.QueryRow(diagCols+`WHERE id=?`, id))
}

func (s *store) recentDiagnostics(device string, limit int) ([]Diagnostic, error) {
	rows, err := s.db.Query(diagCols+`WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT ?`, device, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Diagnostic{}
	for rows.Next() {
		d, err := scanDiagnostic(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ---- monitors ----

func (s *store) monitors() ([]Monitor, error) {
	rows, err := s.db.Query(`SELECT id,name,kind,target,interval_s,enabled,insecure FROM monitors ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Monitor
	for rows.Next() {
		var m Monitor
		if err := rows.Scan(&m.ID, &m.Name, &m.Kind, &m.Target, &m.IntervalS, &m.Enabled, &m.Insecure); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *store) saveMonitor(m Monitor) (int64, error) {
	if m.ID != 0 {
		_, err := s.db.Exec(`UPDATE monitors SET name=?,kind=?,target=?,interval_s=?,enabled=?,insecure=? WHERE id=?`, m.Name, m.Kind, m.Target, m.IntervalS, m.Enabled, m.Insecure, m.ID)
		return m.ID, err
	}
	r, err := s.db.Exec(`INSERT INTO monitors(name,kind,target,interval_s,enabled,insecure) VALUES(?,?,?,?,?,?)`, m.Name, m.Kind, m.Target, m.IntervalS, m.Enabled, m.Insecure)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *store) deleteMonitor(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM checks WHERE monitor_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM monitors WHERE id=?`, id)
	return err
}

func (s *store) addCheck(id int64, c Check) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO checks VALUES(?,?,?,?,?)`, id, c.TS, c.OK, c.LatencyMS, c.Error)
	return err
}

func (s *store) recentChecks(id int64, limit int) ([]Check, error) {
	rows, err := s.db.Query(`SELECT ts,ok,latency_ms,error FROM (SELECT * FROM checks WHERE monitor_id=? ORDER BY ts DESC LIMIT ?) ORDER BY ts`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		var c Check
		if err := rows.Scan(&c.TS, &c.OK, &c.LatencyMS, &c.Error); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// uptime returns the percentage of successful checks since a point in time,
// or nil when there is no data.
func (s *store) uptime(id, since int64) (*float64, error) {
	var v *float64
	err := s.db.QueryRow(`SELECT 100.0*avg(ok) FROM checks WHERE monitor_id=? AND ts>=?`, id, since).Scan(&v)
	return v, err
}

// ---- alerts and settings ----

func (s *store) openAlert(a Alert) (int64, error) {
	r, err := s.db.Exec(`INSERT INTO alerts(key,subject,severity,message,opened_at,closed_at) VALUES(?,?,?,?,?,?)`, a.Key, a.Subject, a.Severity, a.Message, a.OpenedAt, a.ClosedAt)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *store) closeAlert(id, at int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET closed_at=? WHERE id=?`, at, id)
	return err
}

func (s *store) alerts(openOnly bool, limit int) ([]Alert, error) {
	where := ""
	if openOnly {
		where = "WHERE closed_at IS NULL"
	}
	rows, err := s.db.Query(`SELECT id,key,subject,severity,message,opened_at,closed_at FROM alerts `+where+` ORDER BY closed_at IS NULL DESC, opened_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.Key, &a.Subject, &a.Severity, &a.Message, &a.OpenedAt, &a.ClosedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *store) settings() (Settings, error) {
	v := defaultSettings
	var raw string
	err := s.db.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal([]byte(raw), &v)
}

func (s *store) saveSettings(v Settings) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings VALUES(1,?) ON CONFLICT(id) DO UPDATE SET json=excluded.json`, string(b))
	return err
}
