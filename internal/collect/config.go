package collect

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/swiftmade/spar-agent/internal/report"
)

var sshKeys = map[string]bool{
	"port": true, "permitrootlogin": true, "passwordauthentication": true, "kbdinteractiveauthentication": true,
	"challengeresponseauthentication": true, "pubkeyauthentication": true, "permitemptypasswords": true,
	"x11forwarding": true, "maxauthtries": true, "allowusers": true, "allowgroups": true, "ciphers": true,
	"macs": true, "kexalgorithms": true, "usepam": true, "authenticationmethods": true,
}

// SSH reads sshd's effective configuration, includes and defaults resolved (sshd -T), not its config files.
func (s Sys) SSH(ctx context.Context) (*report.SSH, error) {
	out, err := s.Run(ctx, "sshd", "-T")
	if err == ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, errorf("sshd -T", out, err)
	}
	return &report.SSH{Settings: parseSSHD(out)}, nil
}

func parseSSHD(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && sshKeys[strings.ToLower(k)] {
			m[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

var columns = regexp.MustCompile(`\s{2,}`)

// Firewall reports which host firewall is in charge, whether it drops what it does not allow, and the ports
// it allows. RulesKnown is set only when that list is complete. A cloud firewall in front of the host
// (a security group) is invisible from here.
func (s Sys) Firewall(ctx context.Context) (*report.Firewall, error) {
	if out, err := s.Run(ctx, "ufw", "status", "verbose"); err != ErrNotFound && strings.Contains(out, "Status: active") {
		deny := regexp.MustCompile(`Default: (deny|reject) \(incoming\)`).MatchString(out)
		fw := &report.Firewall{Tool: "ufw", Active: true, DefaultDeny: &deny, RulesKnown: true}
		for _, line := range strings.Split(out, "\n") {
			f := columns.Split(strings.TrimSpace(line), -1)
			if len(f) < 2 || !strings.HasPrefix(f[1], "ALLOW") && !strings.HasPrefix(f[1], "LIMIT") {
				continue
			}
			to := strings.TrimSuffix(f[0], " (v6)")
			switch {
			case regexp.MustCompile(`^[0-9][0-9,:]*(/(tcp|udp))?$`).MatchString(to):
				fw.Allowed = append(fw.Allowed, to)
			case strings.HasPrefix(to, "Anywhere") || strings.Contains(to, " on "):
				fw.RulesKnown = false // every port, or rules per interface: spar cannot tell
			default: // an application profile, e.g. "Nginx Full"
				ports := s.ufwProfile(ctx, to)
				if ports == nil {
					fw.RulesKnown = false
				}
				fw.Allowed = append(fw.Allowed, ports...)
			}
		}
		return fw, nil
	}
	if out, err := s.Run(ctx, "firewall-cmd", "--state"); err != ErrNotFound && strings.TrimSpace(out) == "running" {
		deny := true // firewalld rejects what the zone does not allow
		fw := &report.Firewall{Tool: "firewalld", Active: true, DefaultDeny: &deny, RulesKnown: true}
		if list, err := s.Run(ctx, "firewall-cmd", "--list-ports"); err == nil {
			fw.Allowed = append(fw.Allowed, strings.Fields(list)...)
		} else {
			fw.RulesKnown = false
		}
		if list, err := s.Run(ctx, "firewall-cmd", "--list-services"); err == nil {
			for _, svc := range strings.Fields(list) {
				info, err := s.Run(ctx, "firewall-cmd", "--info-service="+svc)
				m := regexp.MustCompile(`(?m)^\s*ports:(.*)$`).FindStringSubmatch(info)
				if err != nil || m == nil {
					fw.RulesKnown = false
					continue
				}
				fw.Allowed = append(fw.Allowed, strings.Fields(m[1])...)
			}
		} else {
			fw.RulesKnown = false
		}
		if rich, err := s.Run(ctx, "firewall-cmd", "--list-rich-rules"); err != nil || strings.TrimSpace(rich) != "" {
			fw.RulesKnown = false
		}
		return fw, nil
	}
	// nftables and iptables rules are too varied to turn into a list of open ports: active, but unknown.
	if out, err := s.Run(ctx, "nft", "list", "chain", "inet", "filter", "input"); err == nil && strings.Contains(out, "hook input") {
		deny := strings.Contains(out, "policy drop")
		return &report.Firewall{Tool: "nftables", Active: true, DefaultDeny: &deny}, nil
	}
	if out, err := s.Run(ctx, "iptables", "-S", "INPUT"); err == nil {
		deny := strings.Contains(out, "-P INPUT DROP") || strings.Contains(out, "-P INPUT REJECT")
		rules := strings.Count(out, "-A INPUT")
		return &report.Firewall{Tool: "iptables", Active: deny || rules > 0, DefaultDeny: &deny}, nil
	}
	return &report.Firewall{Tool: "none"}, nil
}

// ufwProfile returns the ports of a ufw application profile ("Nginx Full" → 80,443/tcp), nil if unknown.
func (s Sys) ufwProfile(ctx context.Context, name string) []string {
	out, err := s.Run(ctx, "ufw", "app", "info", name)
	if err != nil {
		return nil
	}
	_, ports, ok := strings.Cut(out, "Ports:")
	if !ok {
		return nil
	}
	return strings.Fields(ports)
}

// Updates counts pending package updates, and how many are security updates, from the package
// manager's cached metadata. It does not refresh the cache or install anything.
func (s Sys) Updates(ctx context.Context) (*report.Updates, error) {
	if out, err := s.Run(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"); err != ErrNotFound {
		if err != nil {
			return nil, errorf("apt-get -s upgrade", out, err)
		}
		if lists, _ := filepath.Glob(s.path("var/lib/apt/lists/*_Packages*")); len(lists) == 0 {
			return nil, fmt.Errorf("apt has no package lists, so pending updates are unknown: run apt-get update")
		}
		u := &report.Updates{Manager: "apt"}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "Inst ") {
				u.Pending++
				if strings.Contains(line, "-security") || strings.Contains(line, "Debian-Security") {
					u.Security++
				}
			}
		}
		return u, nil
	}
	for _, pm := range []string{"dnf", "yum"} {
		// Same columns from both (advisory, type, package); yum lists only advisories for installed packages
		// by default and has no --updates flag. (The yum variant is untested: Amazon Linux 2's repositories
		// only answer from inside AWS.)
		args := []string{"-q", "--cacheonly", "updateinfo", "list"}
		if pm == "dnf" {
			args = append(args, "--updates")
		}
		out, err := s.Run(ctx, pm, args...)
		if err == ErrNotFound {
			continue
		}
		if cache, _ := filepath.Glob(s.path("var/cache/" + pm + "/*")); len(cache) == 0 {
			return nil, fmt.Errorf("%s has no cached metadata, so pending updates are unknown: run %s makecache", pm, pm)
		}
		if err != nil {
			return nil, errorf(pm+" updateinfo", out, err)
		}
		u := &report.Updates{Manager: pm}
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && !seen[f[2]] {
				seen[f[2]] = true
				u.Pending++
				if strings.Contains(f[1], "Sec") {
					u.Security++
				}
			}
		}
		return u, nil
	}
	if out, err := s.Run(ctx, "apk", "version", "-l", "<"); err != ErrNotFound {
		u := &report.Updates{Manager: "apk"}
		for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if i > 0 && strings.Contains(line, "<") {
				u.Pending++
			}
		}
		return u, nil
	}
	return nil, nil
}
