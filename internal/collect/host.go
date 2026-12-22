package collect

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/swiftmade/spar-agent/internal/report"
)

func (s Sys) Host(ctx context.Context) (report.Host, error) {
	h := report.Host{Arch: runtime.GOARCH}
	if name, err := s.read("proc/sys/kernel/hostname"); err == nil {
		h.Hostname = strings.TrimSpace(name)
	}
	osr, err := s.read("etc/os-release")
	if err != nil {
		osr, _ = s.read("usr/lib/os-release")
	}
	h.OS = parseOSRelease(osr)
	if v, err := s.read("proc/sys/kernel/osrelease"); err == nil {
		h.KernelRunning = strings.TrimSpace(v)
	}
	if up, err := s.read("proc/uptime"); err == nil {
		if f, err := strconv.ParseFloat(strings.Fields(up + " 0")[0], 64); err == nil {
			h.UptimeSeconds = int64(f)
		}
	}
	h.KernelLatest = s.latestKernel()
	h.RebootRequired = s.rebootRequired(ctx, h)
	return h, nil
}

func parseOSRelease(text string) report.OS {
	var o report.OS
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "ID_LIKE":
			o.IDLike = v
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.PrettyName = v
		}
	}
	return o
}

// latestKernel is the newest kernel image in /boot, by version.
func (s Sys) latestKernel() string {
	files, _ := filepath.Glob(s.path("boot/vmlinuz-*"))
	var versions []string
	for _, f := range files {
		versions = append(versions, strings.TrimPrefix(filepath.Base(f), "vmlinuz-"))
	}
	if len(versions) == 0 {
		return ""
	}
	slices.SortFunc(versions, compareVersions)
	return versions[len(versions)-1]
}

func (s Sys) rebootRequired(ctx context.Context, h report.Host) *bool {
	yes, no := true, false
	if s.exists("var/run/reboot-required") || s.exists("run/reboot-required") {
		return &yes
	}
	// RHEL family and Amazon Linux: needs-restarting -r exits 1 when a reboot is needed.
	for _, cmd := range [][]string{{"needs-restarting", "-r"}, {"dnf", "needs-restarting", "-r"}} {
		out, err := s.Run(ctx, cmd[0], cmd[1:]...)
		if err == ErrNotFound {
			continue
		}
		if strings.Contains(out, "Reboot is required") || strings.Contains(out, "Reboot should not be necessary") {
			v := strings.Contains(out, "Reboot is required")
			return &v
		}
	}
	if h.KernelLatest != "" && h.KernelRunning != "" {
		v := h.KernelLatest != h.KernelRunning && compareVersions(h.KernelLatest, h.KernelRunning) > 0
		return &v
	}
	if s.exists("var/lib/dpkg/status") {
		return &no
	}
	return nil
}

// compareVersions orders dotted/dashed versions numerically where it can ("5.15.0-91" < "5.15.0-101").
func compareVersions(a, b string) int {
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		if ea == nil && eb == nil {
			if na != nb {
				return na - nb
			}
			continue
		}
		if c := strings.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return len(pa) - len(pb)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
