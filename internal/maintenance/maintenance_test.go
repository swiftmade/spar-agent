package maintenance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fake struct {
	Manager
	ran *[]string
}

// newFake: a host up for `uptime`, at `now`, with a window on Tuesdays 03:00 for 4 hours, UTC.
func newFake(t *testing.T, now time.Time, uptime time.Duration) fake {
	dir := t.TempDir()
	for _, d := range []string{"etc", "var", "systemd", "proc"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	os.WriteFile(filepath.Join(dir, "proc", "uptime"), []byte(fmt.Sprintf("%.2f 0\n", uptime.Seconds())), 0o644)
	ran := []string{}
	m := Manager{
		ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var"), SystemdDir: filepath.Join(dir, "systemd"), ProcDir: filepath.Join(dir, "proc"),
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			ran = append(ran, strings.Join(append([]string{name}, args...), " "))
			return "", nil
		},
		Now: func() time.Time { return now },
	}
	return fake{m, &ran}
}

var window = &Window{Days: []int{2}, Start: "03:00", Minutes: 240, TimeZone: "UTC"}

func at(s string) time.Time { t, _ := time.Parse("2006-01-02 15:04", s); return t }

func TestApplyInstallsAndRemoves(t *testing.T) {
	f := newFake(t, at("2026-12-21 12:00"), 48*time.Hour)
	ctx := context.Background()
	if err := f.Apply(ctx, true, window); err != nil {
		t.Fatal(err)
	}
	if f.Window() == nil {
		t.Fatal("window not saved")
	}
	if got := strings.Join(*f.ran, "; "); got != "systemctl daemon-reload; systemctl enable --now spar-agent-maintenance.timer" {
		t.Fatalf("ran %q", got)
	}
	*f.ran = nil
	f.Apply(ctx, true, window) // unchanged: nothing to reload
	if len(*f.ran) != 0 {
		t.Fatalf("reloaded for nothing: %v", *f.ran)
	}
	f.Apply(ctx, false, window) // the host's config says no: spar's window does nothing
	if f.Window() != nil {
		t.Fatal("window kept although not allowed")
	}
	if _, err := os.Stat(filepath.Join(f.SystemdDir, timerUnit)); err == nil {
		t.Fatal("timer kept")
	}
	if err := f.Apply(ctx, true, &Window{Days: []int{2}, Start: "nope", Minutes: 60, TimeZone: "UTC"}); err == nil || f.Window() != nil {
		t.Fatal("installed a window it cannot read")
	}
}

func TestRebootIfDueGuards(t *testing.T) {
	ctx := context.Background()
	needed := Facts{Hostname: "web-1", RebootRequired: true, KernelRunning: "5.15.0-91", KernelLatest: "5.15.0-101"}
	inWindow := at("2026-12-22 05:30") // Tuesday, past any stagger (at most 2h into a 4h window)
	cases := []struct {
		name    string
		allowed bool
		now     time.Time
		uptime  time.Duration
		facts   Facts
		setup   func(f fake)
		want    string
	}{
		{"not allowed", false, inWindow, 48 * time.Hour, needed, nil, "not allowed"},
		{"outside", true, at("2026-12-22 08:00"), 48 * time.Hour, needed, nil, "outside"},
		{"held", true, inWindow, 48 * time.Hour, needed, func(f fake) { os.WriteFile(filepath.Join(f.ConfigDir, "no-reboot"), nil, 0o644) }, "held"},
		{"not needed", true, inWindow, 48 * time.Hour, Facts{Hostname: "web-1"}, nil, "no reboot is needed"},
		{"just booted", true, inWindow, 10 * time.Minute, needed, nil, "up only"},
		{"already", true, inWindow, 48 * time.Hour, needed, func(f fake) {
			b, _ := json.Marshal(lastReboot{At: inWindow.Add(-time.Hour)})
			os.WriteFile(filepath.Join(f.StateDir, "last-reboot.json"), b, 0o600)
		}, "already rebooted"},
		{"reboots", true, inWindow, 48 * time.Hour, needed, nil, "rebooting"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t, c.now, c.uptime)
			f.Apply(ctx, true, window)
			*f.ran = nil
			if c.setup != nil {
				c.setup(f)
			}
			got, err := f.RebootIfDue(ctx, c.allowed, c.facts, func(context.Context) (*Window, error) { return window, nil })
			if err != nil || !strings.Contains(got, c.want) {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
			rebooted := len(*f.ran) == 1 && strings.HasPrefix((*f.ran)[0], "shutdown -r +1")
			if rebooted != (c.want == "rebooting") {
				t.Fatalf("ran %v", *f.ran)
			}
		})
	}
}

func TestRebootAsksSparFirst(t *testing.T) {
	ctx := context.Background()
	needed := Facts{Hostname: "web-1", RebootRequired: true, KernelRunning: "5.15.0-91", KernelLatest: "5.15.0-101"}
	inWindow := at("2026-12-22 05:30")
	setup := func() fake {
		f := newFake(t, inWindow, 48*time.Hour)
		f.Apply(ctx, true, window)
		*f.ran = nil
		return f
	}
	// Turned off in spar since the last report: no reboot, and the timer goes.
	f := setup()
	got, _ := f.RebootIfDue(ctx, true, needed, func(context.Context) (*Window, error) { return nil, nil })
	if !strings.Contains(got, "turned off in spar") || f.Window() != nil || strings.Contains(strings.Join(*f.ran, ";"), "shutdown") {
		t.Fatalf("got %q, ran %v", got, *f.ran)
	}
	// Moved to another day.
	f = setup()
	moved := &Window{Days: []int{5}, Start: "03:00", Minutes: 240, TimeZone: "UTC"}
	if got, _ := f.RebootIfDue(ctx, true, needed, func(context.Context) (*Window, error) { return moved, nil }); !strings.Contains(got, "changed in spar") {
		t.Fatalf("got %q", got)
	}
	// spar down: the host agreed to this window, so it stands.
	f = setup()
	got, _ = f.RebootIfDue(ctx, true, needed, func(context.Context) (*Window, error) { return nil, os.ErrDeadlineExceeded })
	if !strings.HasPrefix(got, "rebooting in 1 minute (spar could not be asked") {
		t.Fatalf("got %q", got)
	}
}

func TestStatusAfterReboot(t *testing.T) {
	scheduled := at("2026-12-22 05:30")
	write := func(f fake) {
		b, _ := json.Marshal(lastReboot{At: scheduled, KernelBefore: "5.15.0-91", ExpectedKernel: "5.15.0-101"})
		os.WriteFile(filepath.Join(f.StateDir, "last-reboot.json"), b, 0o600)
	}
	// Booted 30 minutes ago, after the reboot was scheduled, on the new kernel.
	f := newFake(t, scheduled.Add(time.Hour), 30*time.Minute)
	write(f)
	s := f.Status(true, "5.15.0-101")
	if s.LastReboot == nil || !s.LastReboot.Rebooted || !s.LastReboot.OK || s.LastReboot.Problem != "" {
		t.Fatalf("got %+v", s.LastReboot)
	}
	// Same, but the boot loader brought up the old kernel.
	if s := f.Status(true, "5.15.0-91"); s.LastReboot.OK || !strings.Contains(s.LastReboot.Problem, "boot loader") {
		t.Fatalf("got %+v", s.LastReboot)
	}
	// Scheduled 2 hours ago, never happened (shutdown -c).
	f = newFake(t, scheduled.Add(2*time.Hour), 48*time.Hour)
	write(f)
	if s := f.Status(true, "5.15.0-91"); s.LastReboot == nil || s.LastReboot.Rebooted || !strings.Contains(s.LastReboot.Problem, "did not happen") {
		t.Fatalf("got %+v", s.LastReboot)
	}
}
