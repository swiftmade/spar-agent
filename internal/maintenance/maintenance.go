package maintenance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/swiftmade/spar-agent/internal/report"
)

// MinUptime keeps a host that keeps needing a reboot from rebooting in a loop.
const MinUptime = time.Hour

const (
	serviceUnit = "spar-agent-maintenance.service"
	timerUnit   = "spar-agent-maintenance.timer"
	service     = `[Unit]
Description=Reboot for a pending kernel update, inside the maintenance window set in spar

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spar-agent maintenance
`
	// Every 15 minutes: the agent itself decides whether this is inside the window, in the window's own time
	// zone, so the timer does not depend on systemd's time zone support.
	timer = `[Unit]
Description=Check the maintenance window every 15 minutes

[Timer]
OnCalendar=*:0/15
AccuracySec=1min

[Install]
WantedBy=timers.target
`
)

// Manager keeps the local side of maintenance: the window spar sent, the timer, and the record of the
// agent's own reboots. Paths are fields so tests can point them elsewhere.
type Manager struct {
	ConfigDir  string // /etc/spar-agent: the window, and the no-reboot file
	StateDir   string // /var/lib/spar-agent: the last reboot
	SystemdDir string // /etc/systemd/system
	ProcDir    string // /proc
	Run        func(ctx context.Context, name string, args ...string) (string, error)
	Now        func() time.Time
}

func Host(run func(ctx context.Context, name string, args ...string) (string, error)) Manager {
	return Manager{ConfigDir: "/etc/spar-agent", StateDir: "/var/lib/spar-agent", SystemdDir: "/etc/systemd/system", ProcDir: "/proc", Run: run, Now: time.Now}
}

// lastReboot is what the agent writes just before it reboots.
type lastReboot struct {
	At             time.Time `json:"at"`
	KernelBefore   string    `json:"kernelBefore"`
	ExpectedKernel string    `json:"expectedKernel,omitempty"`
}

// Apply installs the timer and the window when both sides allow it, and removes them otherwise.
func (m Manager) Apply(ctx context.Context, allowed bool, w *Window) error {
	windowFile := filepath.Join(m.ConfigDir, "maintenance.json")
	if !allowed || w == nil {
		os.Remove(windowFile)
		if _, err := os.Stat(filepath.Join(m.SystemdDir, timerUnit)); err == nil {
			m.Run(ctx, "systemctl", "disable", "--now", timerUnit)
			os.Remove(filepath.Join(m.SystemdDir, timerUnit))
			os.Remove(filepath.Join(m.SystemdDir, serviceUnit))
			m.Run(ctx, "systemctl", "daemon-reload")
		}
		return nil
	}
	if _, err := w.Due(m.Now(), ""); err != nil {
		return err // never install a window the agent cannot read
	}
	b, _ := json.Marshal(w)
	if err := os.WriteFile(windowFile, b, 0o600); err != nil {
		return err
	}
	changed := false
	for name, content := range map[string]string{serviceUnit: service, timerUnit: timer} {
		path := filepath.Join(m.SystemdDir, name)
		if current, err := os.ReadFile(path); err == nil && string(current) == content {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		if out, err := m.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %v %s", err, out)
		}
		if out, err := m.Run(ctx, "systemctl", "enable", "--now", timerUnit); err != nil {
			return fmt.Errorf("systemctl enable %s: %v %s", timerUnit, err, out)
		}
	}
	return nil
}

// Window returns the window spar last sent, if the host has one installed.
func (m Manager) Window() *Window {
	b, err := os.ReadFile(filepath.Join(m.ConfigDir, "maintenance.json"))
	if err != nil {
		return nil
	}
	var w Window
	if json.Unmarshal(b, &w) != nil {
		return nil
	}
	return &w
}

// Facts are what RebootIfDue needs to know about the host, from the collectors.
type Facts struct {
	Hostname       string
	RebootRequired bool
	KernelRunning  string
	KernelLatest   string
}

// Confirm asks spar for the host's current window just before a reboot, so turning the window off in
// spar takes effect at once rather than at the next daily report. An error means spar could not be asked.
type Confirm func(ctx context.Context) (*Window, error)

// RebootIfDue reboots when every condition holds, and says why it did not otherwise: the host allows it,
// a window is set and this is this host's time in it, a reboot is actually needed, nobody put the
// no-reboot file in place, the host has been up an hour, it has not rebooted in this window already, and
// spar still has this window (if spar cannot be reached, the window it last sent stands: the host agreed).
func (m Manager) RebootIfDue(ctx context.Context, allowed bool, f Facts, confirm Confirm) (string, error) {
	now := m.Now()
	w := m.Window()
	switch {
	case !allowed:
		return "reboots are not allowed on this host (allowReboot in /etc/spar-agent/config.json)", nil
	case w == nil:
		return "no maintenance window is set in spar", nil
	}
	due, err := w.Due(now, f.Hostname)
	if err != nil {
		return "", err
	}
	if !due {
		return "outside this host's time in the maintenance window", nil
	}
	if _, err := os.Stat(filepath.Join(m.ConfigDir, "no-reboot")); err == nil {
		return "held: /etc/spar-agent/no-reboot exists", nil
	}
	if !f.RebootRequired {
		return "no reboot is needed", nil
	}
	if up := m.uptime(); up < MinUptime {
		return fmt.Sprintf("up only %v: waiting at least %v between reboots", up.Round(time.Minute), MinUptime), nil
	}
	if last := m.readLast(); last != nil && now.Sub(last.At) < time.Duration(w.Minutes)*time.Minute {
		return "already rebooted in this window", nil
	}
	note := ""
	if current, err := confirm(ctx); err != nil {
		note = fmt.Sprintf(" (spar could not be asked, %v: the window it last sent stands)", err)
	} else {
		if err := m.Apply(ctx, allowed, current); err != nil {
			return "", err
		}
		if current == nil {
			return "the window was turned off in spar: timer removed", nil
		}
		if due, _ := current.Due(now, f.Hostname); !due {
			return "the window was changed in spar: not this host's time any more", nil
		}
	}
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return "", err
	}
	b, _ := json.Marshal(lastReboot{At: now.UTC(), KernelBefore: f.KernelRunning, ExpectedKernel: f.KernelLatest})
	if err := os.WriteFile(filepath.Join(m.StateDir, "last-reboot.json"), b, 0o600); err != nil {
		return "", err
	}
	msg := "spar-agent: rebooting in 1 minute, in the maintenance window, to apply installed updates"
	if out, err := m.Run(ctx, "shutdown", "-r", "+1", msg); err != nil {
		return "", fmt.Errorf("shutdown -r: %v %s", err, out)
	}
	return "rebooting in 1 minute" + note, nil
}

// Status is the maintenance section of the report: what this host allows and has, and its last reboot.
func (m Manager) Status(allowed bool, kernelRunning string) *report.Maintenance {
	s := &report.Maintenance{Allowed: allowed, WindowInstalled: m.Window() != nil}
	_, err := os.Stat(filepath.Join(m.ConfigDir, "no-reboot"))
	s.Held = err == nil
	last := m.readLast()
	if last == nil {
		return s
	}
	booted := m.Now().Add(-m.uptime())
	lr := &report.LastReboot{At: last.At, KernelBefore: last.KernelBefore, ExpectedKernel: last.ExpectedKernel, KernelAfter: kernelRunning}
	switch {
	case booted.After(last.At):
		lr.Rebooted = true
		lr.OK = last.ExpectedKernel == "" || kernelRunning == last.ExpectedKernel
	case m.Now().Sub(last.At) > 10*time.Minute:
		lr.Problem = "the reboot was scheduled but did not happen (cancelled with shutdown -c?)"
	default:
		return s // scheduled, about to happen
	}
	if lr.Rebooted && !lr.OK {
		lr.Problem = fmt.Sprintf("rebooted, but the kernel is %s, not the installed %s: check the boot loader's default", kernelRunning, last.ExpectedKernel)
	}
	s.LastReboot = lr
	return s
}

func (m Manager) readLast() *lastReboot {
	b, err := os.ReadFile(filepath.Join(m.StateDir, "last-reboot.json"))
	if err != nil {
		return nil
	}
	var l lastReboot
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	return &l
}

func (m Manager) uptime() time.Duration {
	b, err := os.ReadFile(filepath.Join(m.ProcDir, "uptime"))
	if err != nil {
		return 0
	}
	f, err := strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
	if err != nil {
		return 0
	}
	return time.Duration(f * float64(time.Second))
}
