package collect

import (
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/swiftmade/spar-agent/internal/report"
)

// Listeners reads listening sockets from /proc/net (no packets sent, nothing scanned) and names the
// process behind each one.
func (s Sys) Listeners(procs []proc) ([]report.Listener, error) {
	// Several processes can hold one socket (a master and its workers, or systemd passing it on with socket
	// activation): name the service, so prefer anyone over systemd (pid 1), then the oldest (lowest pid).
	owner := map[string]proc{}
	for _, p := range procs {
		for _, inode := range p.Sockets {
			if cur, ok := owner[inode]; !ok || (cur.PID == 1 && p.PID != 1) || (p.PID != 1 && p.PID < cur.PID) {
				owner[inode] = p
			}
		}
	}
	var out []report.Listener
	seen := map[string]bool{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		text, err := s.read("proc/net/" + proto)
		if err != nil {
			continue
		}
		for _, l := range parseNet(proto, text) {
			p, ok := owner[l.inode]
			if ok {
				l.Process, l.PID, l.User, l.Container = p.Comm, p.PID, p.User, p.Container
			}
			key := fmt.Sprintf("%s|%s|%d", l.Proto, l.Address, l.Port)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, l.Listener)
		}
	}
	if len(out) == 0 && len(seen) == 0 {
		if _, err := s.read("proc/net/tcp"); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out, nil
}

type socket struct {
	report.Listener
	inode string
}

// parseNet reads /proc/net/{tcp,udp}[6]: listening TCP sockets (state 0A), and UDP sockets bound with no peer.
func parseNet(proto, text string) []socket {
	var out []socket
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 10 {
			continue
		}
		local, remote, state, inode := f[1], f[2], f[3], f[9]
		tcp := strings.HasPrefix(proto, "tcp")
		if tcp && state != "0A" {
			continue
		}
		if !tcp && !strings.HasSuffix(remote, ":0000") {
			continue
		}
		addr, port, ok := decodeAddr(local)
		if !ok || inode == "0" {
			continue
		}
		out = append(out, socket{report.Listener{Proto: proto, Address: addr, Port: port}, inode})
	}
	return out
}

// decodeAddr turns "0100007F:0016" into 127.0.0.1, 22. The address is stored as 32-bit words in host
// (little-endian) byte order.
func decodeAddr(s string) (string, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.IP(raw).String(), int(port), true
}
