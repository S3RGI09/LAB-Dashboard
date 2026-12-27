package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"syscall"
	"time"
)

// Wire protocol v2. The shared token never crosses the network.
//
//	server -> {"type":"HELLO","v":2,"nonce":S}
//	agent  -> {"type":"AUTH","id":ID,"nonce":C,"mac":HMAC(token,"agent|S|C|ID")}
//	server -> {"type":"WELCOME","mac":HMAC(token,"server|S|C|ID")}
//
// After that every line is "<hex mac> <json>", with
// mac = HMAC(HMAC(token,"session|S|C|ID"), "<A or S>|<sequence>|<json>").
// This gives mutual authentication, integrity and replay protection.
// It does not encrypt: telemetry is readable on the wire.
const (
	discoveryPort = 39001
	maxFrame      = 128 << 10
	macHexLen     = sha256.Size * 2
)

func sign(key []byte, msg string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return hex.EncodeToString(h.Sum(nil))
}

func macEqual(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // no entropy source: nothing can be done safely
	}
	return hex.EncodeToString(b)
}

func isHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n
}

func validAgentID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

type handshake struct {
	Type  string `json:"type"`
	V     int    `json:"v,omitempty"`
	ID    string `json:"id,omitempty"`
	Nonce string `json:"nonce,omitempty"`
	MAC   string `json:"mac,omitempty"`
}

// session is an authenticated agent connection.
type session struct {
	id     string
	conn   net.Conn
	r      *bufio.Reader
	key    []byte
	rxSeq  uint64 // used only by the reading goroutine
	sendMu sync.Mutex
	txSeq  uint64
}

func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err // includes bufio.ErrBufferFull for oversized frames
	}
	return line[:len(line)-1], nil
}

func writeLine(c net.Conn, b []byte) error {
	if err := c.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	_, err := c.Write(append(b, '\n'))
	return err
}

func acceptSession(conn net.Conn, token string) (*session, error) {
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	serverNonce := randomHex(16)
	b, _ := json.Marshal(handshake{Type: "HELLO", V: 2, Nonce: serverNonce})
	if err := writeLine(conn, b); err != nil {
		return nil, err
	}
	// Small buffer until the peer has proved it knows the token.
	pre := bufio.NewReaderSize(conn, 1024)
	line, err := readLine(pre)
	if err != nil {
		return nil, err
	}
	var h handshake
	if json.Unmarshal(line, &h) != nil || h.Type != "AUTH" || !validAgentID(h.ID) || !isHex(h.Nonce, 16) {
		return nil, errors.New("bad handshake (agent older than v1.0?)")
	}
	ctx := serverNonce + "|" + h.Nonce + "|" + h.ID
	if !macEqual(h.MAC, sign([]byte(token), "agent|"+ctx)) {
		return nil, errors.New("wrong shared secret")
	}
	b, _ = json.Marshal(handshake{Type: "WELCOME", MAC: sign([]byte(token), "server|"+ctx)})
	if err := writeLine(conn, b); err != nil {
		return nil, err
	}
	return &session{id: h.ID, conn: conn, r: bufio.NewReaderSize(pre, maxFrame),
		key: []byte(sign([]byte(token), "session|"+ctx))}, nil
}

func (s *session) read(v any) error {
	line, err := readLine(s.r)
	if err != nil {
		return err
	}
	if len(line) < macHexLen+3 || line[macHexLen] != ' ' {
		return errors.New("malformed frame")
	}
	body := line[macHexLen+1:]
	if !macEqual(string(line[:macHexLen]), sign(s.key, fmt.Sprintf("A|%d|%s", s.rxSeq, body))) {
		return errors.New("frame authentication failed")
	}
	s.rxSeq++
	return json.Unmarshal(body, v)
}

func (s *session) send(v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	mac := sign(s.key, fmt.Sprintf("S|%d|%s", s.txSeq, body))
	s.txSeq++
	return writeLine(s.conn, append([]byte(mac+" "), body...))
}

// broadcastDiscovery announces the listener on every IPv4 interface. The
// announcement is signed, so agents ignore servers with a different secret.
func broadcastDiscovery(ctx context.Context, token string, port int) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		log.Printf("Discovery disabled: %v", err)
		return
	}
	defer conn.Close()
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
				log.Printf("Enable broadcast: %v", err)
			}
		})
	}
	payload := []byte(fmt.Sprintf("LABCC2:%d:%s", port, sign([]byte(token), fmt.Sprintf("discovery|%d", port))))
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		// A missing network is normal (laptop without Wi-Fi); keep trying quietly.
		for _, ip := range broadcastAddrs() {
			_, _ = conn.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: discoveryPort})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func broadcastAddrs() []net.IP {
	out := []net.IP{net.IPv4(127, 0, 0, 1)}
	ifs, err := net.Interfaces()
	if err != nil {
		return append(out, net.IPv4bcast)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || len(n.Mask) != net.IPv4len {
				continue
			}
			ip := make(net.IP, net.IPv4len)
			for k, b := range n.IP.To4() {
				ip[k] = b | ^n.Mask[k]
			}
			out = append(out, ip)
		}
	}
	return out
}
