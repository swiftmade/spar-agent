// Package report is what the agent sends to spar: facts about the host, not verdicts. spar's server
// decides what is a problem, so rules and severities can change without upgrading agents.
package report

import "time"

const Schema = 1

type Report struct {
	Schema       int        `json:"schema"`
	AgentVersion string     `json:"agentVersion"`
	CollectedAt  time.Time  `json:"collectedAt"`
	Host         Host       `json:"host"`
	Listeners    []Listener `json:"listeners"`
	Runtimes     []Runtime  `json:"runtimes"`
	SSH          *SSH       `json:"ssh"`
	Firewall     *Firewall  `json:"firewall"`
	Docker       *Docker    `json:"docker"`
	Updates      *Updates   `json:"updates"`
	Packages     *Packages  `json:"packages"`
	Sites        []Site     `json:"sites"`
	// Maintenance: whether this host allows spar to reboot it in a maintenance window, and its last such reboot.
	Maintenance *Maintenance `json:"maintenance"`
	// Errors names collectors that could not run, and why. A missing section is not a clean bill of health.
	Errors map[string]string `json:"errors"`
}

type Maintenance struct {
	// Allowed: this host's config lets spar-agent reboot it (allowReboot). Without it, a window set in spar does nothing.
	Allowed         bool `json:"allowed"`
	WindowInstalled bool `json:"windowInstalled"`
	// Held: someone put /etc/spar-agent/no-reboot in place.
	Held       bool        `json:"held"`
	LastReboot *LastReboot `json:"lastReboot,omitempty"`
}

// LastReboot is the agent's own most recent reboot, and whether it did what it was for.
type LastReboot struct {
	At             time.Time `json:"at"`
	KernelBefore   string    `json:"kernelBefore"`
	ExpectedKernel string    `json:"expectedKernel,omitempty"`
	KernelAfter    string    `json:"kernelAfter"`
	Rebooted       bool      `json:"rebooted"`
	OK             bool      `json:"ok"`
	Problem        string    `json:"problem,omitempty"`
}

type Host struct {
	Hostname      string `json:"hostname"`
	OS            OS     `json:"os"`
	Arch          string `json:"arch"`
	KernelRunning string `json:"kernelRunning"`
	// KernelLatest is the newest kernel installed in /boot; when it differs from the running one, a reboot is due.
	KernelLatest   string `json:"kernelLatest,omitempty"`
	UptimeSeconds  int64  `json:"uptimeSeconds"`
	RebootRequired *bool  `json:"rebootRequired"`
}

// OS is /etc/os-release.
type OS struct {
	ID         string `json:"id"`
	IDLike     string `json:"idLike,omitempty"`
	VersionID  string `json:"versionId"`
	PrettyName string `json:"prettyName"`
}

// Listener is a socket accepting connections or datagrams, and who owns it.
type Listener struct {
	Proto   string `json:"proto"` // tcp, tcp6, udp, udp6
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
	User    string `json:"user,omitempty"`
	// Container is the short id of the container the process runs in, if any.
	Container string `json:"container,omitempty"`
}

// Runtime is a language runtime or server found running on the host (not in a container).
type Runtime struct {
	Name    string   `json:"name"` // php, nodejs, python, ruby, java, nginx, apache, mysql, mariadb, postgresql, redis, mongodb
	Version string   `json:"version"`
	Path    string   `json:"path"`
	Users   []string `json:"users"`
	// Processes counts running processes of this binary.
	Processes int `json:"processes"`
	// RestartPending: the binary was replaced on disk (an upgrade) but the running processes are the old one.
	RestartPending bool `json:"restartPending,omitempty"`
	// Note says why Version is empty, when the agent chose not to run the binary.
	Note string `json:"note,omitempty"`
}

// SSH holds sshd's effective settings (sshd -T), the subset that matters for security.
type SSH struct {
	Settings map[string]string `json:"settings"`
}

type Firewall struct {
	Tool   string `json:"tool"` // ufw, firewalld, nftables, iptables, none
	Active bool   `json:"active"`
	// DefaultDeny reports whether incoming traffic not explicitly allowed is dropped, when that is known.
	DefaultDeny *bool `json:"defaultDeny"`
	// Allowed lists open ports ("22/tcp", "6000:7000/tcp"). RulesKnown is true only when it is complete;
	// otherwise spar cannot tell whether a port is blocked.
	Allowed    []string `json:"allowed,omitempty"`
	RulesKnown bool     `json:"rulesKnown"`
}

type Docker struct {
	Version    string      `json:"version"`
	Containers []Container `json:"containers"`
}

type Container struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Image        string `json:"image"`
	Privileged   bool   `json:"privileged"`
	NetworkMode  string `json:"networkMode"`
	User         string `json:"user"`
	DockerSocket bool   `json:"dockerSocket"`
	Ports        []Port `json:"ports"`
}

type Port struct {
	HostIP        string `json:"hostIp"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Proto         string `json:"proto"`
}

type Updates struct {
	Manager  string `json:"manager"` // apt, dnf, yum, apk
	Pending  int    `json:"pending"`
	Security int    `json:"security"`
}

// Packages are vulnerable OS packages, from trivy scanning the package database only (never the disk).
type Packages struct {
	Scanner string `json:"scanner"`
	Version string `json:"version"`
	Vulns   []Vuln `json:"vulns"`
}

type Vuln struct {
	ID      string `json:"id"`
	Package string `json:"package"`
	// Source is the source package it was built from: libc6 and libc-bin are both glibc, fixed together.
	Source    string `json:"source,omitempty"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Severity  string `json:"severity"`
	Title     string `json:"title,omitempty"`
	Status    string `json:"status,omitempty"`
}

// Site is a virtual host a web server on this host is configured to serve: how spar suggests which
// domains this host serves.
type Site struct {
	Server   string   `json:"server"` // nginx, apache
	Names    []string `json:"names"`
	Listen   []string `json:"listen"`
	Root     string   `json:"root,omitempty"`
	Upstream string   `json:"upstream,omitempty"` // proxy_pass or fastcgi_pass target
}
