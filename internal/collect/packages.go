package collect

import (
	"context"
	"encoding/json"
	"regexp"

	"github.com/swiftmade/spar-agent/internal/report"
)

// Packages asks trivy about the OS packages only (dpkg, rpm, apk databases). Never the whole disk:
// application directories and secrets are not the agent's business, and scanning them is noise.
func (s Sys) Packages(ctx context.Context, trivy string) (*report.Packages, error) {
	if trivy == "" {
		trivy = "trivy"
	}
	versionOut, err := s.Run(ctx, trivy, "--version")
	if err == ErrNotFound {
		return nil, nil
	}
	out, err := s.runQuiet(ctx, trivy, "rootfs", "--scanners", "vuln", "--pkg-types", "os", "--list-all-pkgs", "--format", "json", "--quiet",
		"--skip-dirs", "/proc,/sys,/dev,/run,/tmp,/var/lib/docker,/var/lib/containerd,/home,/root,/srv,/opt,/var/www,/usr/local,/usr/lib/node_modules,/usr/share", s.Root)
	if err != nil {
		return nil, errorf("trivy rootfs", out, err)
	}
	var parsed struct {
		Results []struct {
			Class    string
			Packages []struct {
				ID, SrcName string
			}
			Vulnerabilities []struct {
				VulnerabilityID, PkgID, PkgName, InstalledVersion, FixedVersion, Severity, Title, Status string
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, err
	}
	p := &report.Packages{Scanner: "trivy", Vulns: []report.Vuln{}}
	if m := regexp.MustCompile(`Version: (\S+)`).FindStringSubmatch(versionOut); m != nil {
		p.Version = m[1]
	}
	for _, r := range parsed.Results {
		if r.Class != "os-pkgs" {
			continue
		}
		source := map[string]string{}
		for _, pkg := range r.Packages {
			source[pkg.ID] = pkg.SrcName
		}
		for _, v := range r.Vulnerabilities {
			p.Vulns = append(p.Vulns, report.Vuln{ID: v.VulnerabilityID, Package: v.PkgName, Source: source[v.PkgID], Installed: v.InstalledVersion, Fixed: v.FixedVersion, Severity: v.Severity, Title: v.Title, Status: v.Status})
		}
	}
	return p, nil
}
