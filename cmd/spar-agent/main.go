// Command spar-agent reports facts about this host to spar: what listens, which runtimes run, how sshd,
// the firewall and Docker are set up, pending updates and vulnerable OS packages. It only connects out
// to spar; it opens no port and scans nothing on the network.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/swiftmade/spar-agent/internal/collect"
	"github.com/swiftmade/spar-agent/internal/maintenance"
	"github.com/swiftmade/spar-agent/internal/send"
)

var version = "dev"

type config struct {
	Server string `json:"server"`
	Key    string `json:"key"`
	Trivy  string `json:"trivy,omitempty"`
	// AllowReboot lets the agent reboot this host for pending kernel updates, inside the maintenance window
	// set in spar. Off unless installed with SPAR_ALLOW_REBOOT=1: spar alone cannot turn it on.
	AllowReboot bool `json:"allowReboot,omitempty"`
}

func main() {
	fs := flag.NewFlagSet("spar-agent", flag.ExitOnError)
	configPath := fs.String("config", "/etc/spar-agent/config.json", "config file with server and key")
	dryRun := fs.Bool("dry-run", false, "print the report instead of sending it")
	showVersion := fs.Bool("version", false, "print the version")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: spar-agent [--dry-run] [--config path]\n       spar-agent maintenance   reboot now if a kernel update waits and this is the window\n\nSPAR_SERVER and SPAR_AGENT_KEY override the config file.\n\n")
		fs.PrintDefaults()
	}
	args := os.Args[1:]
	maintenanceRun := len(args) > 0 && args[0] == "maintenance"
	if maintenanceRun {
		args = args[1:]
	}
	_ = fs.Parse(args)
	if *showVersion {
		fmt.Println(version)
		return
	}
	cfg, err := load(*configPath)
	if err != nil && !*dryRun {
		fail(err)
	}
	ctx := context.Background()
	sys := collect.Host()
	mgr := maintenance.Host(sys.Run)
	if maintenanceRun {
		host, _ := sys.Host(ctx)
		outcome, err := mgr.RebootIfDue(ctx, cfg.AllowReboot, maintenance.Facts{
			Hostname:       host.Hostname,
			RebootRequired: host.RebootRequired != nil && *host.RebootRequired,
			KernelRunning:  host.KernelRunning,
			KernelLatest:   host.KernelLatest,
		}, func(ctx context.Context) (*maintenance.Window, error) { return send.Window(ctx, cfg.Server, cfg.Key) })
		if err != nil {
			fail(err)
		}
		fmt.Println("spar-agent maintenance:", outcome)
		return
	}
	if !cfg.AllowReboot && !*dryRun {
		// Opted out on this host: take down any window now, so the report says so today, not tomorrow.
		if err := mgr.Apply(ctx, false, nil); err != nil {
			fmt.Fprintln(os.Stderr, "spar-agent: maintenance window:", err)
		}
	}
	r := sys.All(ctx, version, cfg.Trivy)
	r.Maintenance = mgr.Status(cfg.AllowReboot, r.Host.KernelRunning)
	if *dryRun {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return
	}
	reply, err := send.Report(ctx, cfg.Server, cfg.Key, r)
	if err != nil {
		fail(err)
	}
	if err := mgr.Apply(ctx, cfg.AllowReboot, reply.Maintenance); err != nil {
		fmt.Fprintln(os.Stderr, "spar-agent: maintenance window:", err)
	}
	fmt.Printf("spar-agent: reported %d listeners, %d runtimes, %d problems collecting\n", len(r.Listeners), len(r.Runtimes), len(r.Errors))
}

func load(path string) (config, error) {
	var c config
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return c, err
	}
	if v := os.Getenv("SPAR_SERVER"); v != "" {
		c.Server = v
	}
	if v := os.Getenv("SPAR_AGENT_KEY"); v != "" {
		c.Key = v
	}
	if c.Server == "" || c.Key == "" {
		return c, fmt.Errorf("no server or key: run the install command spar shows for this host, or set SPAR_SERVER and SPAR_AGENT_KEY")
	}
	return c, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "spar-agent:", err)
	os.Exit(1)
}
