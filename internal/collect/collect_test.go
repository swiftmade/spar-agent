package collect

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeSys answers commands from a table; anything else is not installed.
func fakeSys(root string, answers map[string]string) Sys {
	return Sys{Root: root, Run: func(_ context.Context, name string, args ...string) (string, error) {
		out, ok := answers[strings.TrimSpace(name+" "+strings.Join(args, " "))]
		if !ok {
			return "", ErrNotFound
		}
		return out, nil
	}}
}

func TestUFW(t *testing.T) {
	s := fakeSys("/", map[string]string{
		"ufw status verbose": `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere
Nginx Full                 ALLOW IN    Anywhere
3306,6379/tcp              ALLOW IN    10.0.0.0/8
6000:6010/tcp              ALLOW IN    Anywhere
22/tcp (v6)                LIMIT IN    Anywhere (v6)
`,
		"ufw app info Nginx Full": "Profile: Nginx Full\nTitle: Web Server (Nginx, HTTP + HTTPS)\n\nPorts:\n  80,443/tcp\n",
	})
	fw, err := s.Firewall(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !fw.Active || !*fw.DefaultDeny || !fw.RulesKnown {
		t.Fatalf("got %+v", fw)
	}
	want := []string{"22/tcp", "80,443/tcp", "3306,6379/tcp", "6000:6010/tcp", "22/tcp"}
	if !reflect.DeepEqual(fw.Allowed, want) {
		t.Fatalf("allowed %v", fw.Allowed)
	}
}

func TestUFWUnknownRules(t *testing.T) {
	s := fakeSys("/", map[string]string{
		"ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo                         Action      From\n--                         ------      ----\nAnywhere                   ALLOW IN    192.168.1.0/24\nMystery App                ALLOW IN    Anywhere\n",
	})
	fw, _ := s.Firewall(context.Background())
	if fw.RulesKnown {
		t.Fatal("a rule for every port, and an unreadable profile, must make the list unknown")
	}
}

func TestFirewalldAndIptables(t *testing.T) {
	fw, _ := fakeSys("/", map[string]string{
		"firewall-cmd --state":              "running\n",
		"firewall-cmd --list-ports":         "8080/tcp\n",
		"firewall-cmd --list-services":      "ssh redis\n",
		"firewall-cmd --info-service=ssh":   "ssh\n  ports: 22/tcp\n  protocols:\n",
		"firewall-cmd --info-service=redis": "redis\n  ports: 6379/tcp\n",
		"firewall-cmd --list-rich-rules":    "",
	}).Firewall(context.Background())
	if !fw.RulesKnown || !reflect.DeepEqual(fw.Allowed, []string{"8080/tcp", "22/tcp", "6379/tcp"}) {
		t.Fatalf("firewalld %+v", fw)
	}
	fw, _ = fakeSys("/", map[string]string{"iptables -S INPUT": "-P INPUT DROP\n-A INPUT -p tcp --dport 6379 -j ACCEPT\n"}).Firewall(context.Background())
	if !fw.Active || !*fw.DefaultDeny || fw.RulesKnown {
		t.Fatalf("iptables %+v", fw)
	}
}

func TestTrustedRefusesUserBinaries(t *testing.T) {
	dir := t.TempDir() // owned by the test user, not root
	bin := filepath.Join(dir, "python3")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (Sys{Root: "/"}).trusted(bin); err == nil && os.Geteuid() != 0 {
		t.Fatal("a binary in a user's directory must not be run as root")
	}
	if err := (Sys{Root: "/"}).trusted("relative/python3"); err == nil {
		t.Fatal("relative paths must be refused")
	}
}

func TestListenerOwnerPrefersServiceOverSystemd(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0 100 0 0 10 0\n"), 0o644)
	procs := []proc{{PID: 812, Comm: "sshd", User: "root", Sockets: []string{"4242"}}, {PID: 1, Comm: "systemd", User: "root", Sockets: []string{"4242"}}, {PID: 900, Comm: "sshd", User: "sshd", Sockets: []string{"4242"}}}
	ls, err := (Sys{Root: root}).Listeners(procs)
	if err != nil || len(ls) != 1 || ls[0].Process != "sshd" || ls[0].PID != 812 {
		t.Fatalf("got %+v %v", ls, err)
	}
}
