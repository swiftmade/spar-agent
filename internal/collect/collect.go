package collect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/swiftmade/spar-agent/internal/report"
)

// All runs every collector. One failing collector is recorded in Errors and does not stop the others.
func (s Sys) All(ctx context.Context, version, trivy string) report.Report {
	r := report.Report{Schema: report.Schema, AgentVersion: version, CollectedAt: time.Now().UTC(), Errors: map[string]string{}}
	note := func(name string, err error) {
		if err != nil {
			r.Errors[name] = err.Error()
		}
	}
	var err error
	r.Host, err = s.Host(ctx)
	note("host", err)
	procs := s.processes()
	r.Listeners, err = s.Listeners(procs)
	note("listeners", err)
	r.Runtimes = s.Runtimes(ctx, procs)
	r.SSH, err = s.SSH(ctx)
	note("ssh", err)
	r.Firewall, err = s.Firewall(ctx)
	note("firewall", err)
	r.Docker, err = s.Docker(ctx)
	note("docker", err)
	r.Updates, err = s.Updates(ctx)
	note("updates", err)
	r.Sites, err = s.Sites(ctx)
	note("sites", err)
	r.Packages, err = s.Packages(ctx, trivy)
	note("packages", err)
	if os.Geteuid() != 0 && s.Root == "/" {
		r.Errors["privileges"] = "not running as root: other users' processes, sshd -T and the Docker socket may be unreadable"
	}
	return r
}

// runQuiet runs a command keeping only stdout (trivy writes progress to stderr).
func (s Sys) runQuiet(ctx context.Context, name string, args ...string) (string, error) {
	if s.Root != "/" {
		return s.Run(ctx, name, args...)
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return stderr.String(), err
	}
	return string(out), nil
}

func errorf(what, out string, err error) error {
	out = strings.TrimSpace(out)
	if len(out) > 300 {
		out = out[len(out)-300:]
	}
	if out == "" {
		return fmt.Errorf("%s: %v", what, err)
	}
	return fmt.Errorf("%s: %v: %s", what, err, out)
}
