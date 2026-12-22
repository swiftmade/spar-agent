package collect

import (
	"context"
	"regexp"
	"strings"

	"github.com/swiftmade/spar-agent/internal/report"
)

// Sites lists the virtual hosts nginx and Apache are configured to serve, from their own view of their
// configuration (nginx -T, apachectl -S), so spar can suggest which domains this host serves.
func (s Sys) Sites(ctx context.Context) ([]report.Site, error) {
	var sites []report.Site
	if out, err := s.Run(ctx, "nginx", "-T"); err != ErrNotFound {
		if err != nil {
			return nil, errorf("nginx -T", out, err)
		}
		sites = append(sites, parseNginx(out)...)
	}
	for _, cmd := range []string{"apache2ctl", "apachectl", "httpd"} {
		if out, err := s.Run(ctx, cmd, "-S"); err != ErrNotFound {
			sites = append(sites, parseApache(out)...)
			break
		}
	}
	return sites, nil
}

// parseNginx reads server blocks from nginx -T: names, listen directives, root, and where requests go.
func parseNginx(conf string) []report.Site {
	var sites []report.Site
	var cur *nginxServer
	depth, serverDepth := 0, -1
	for _, raw := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if cur == nil && regexp.MustCompile(`^server\s*\{`).MatchString(line) {
			cur = &nginxServer{report.Site{Server: "nginx"}}
			serverDepth = depth
		}
		if cur != nil {
			for _, stmt := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == '{' || r == '}' }) {
				cur.directive(strings.Fields(stmt))
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if cur != nil && depth <= serverDepth {
			if len(cur.Names) > 0 {
				sites = append(sites, cur.Site)
			}
			cur, serverDepth = nil, -1
		}
	}
	return sites
}

type nginxServer struct{ report.Site }

func (cur *nginxServer) directive(f []string) {
	switch {
	case len(f) > 1 && f[0] == "server_name":
		for _, n := range f[1:] {
			if n != "_" && n != `""` && n != "localhost" {
				cur.Names = append(cur.Names, n)
			}
		}
	case len(f) > 1 && f[0] == "listen":
		cur.Listen = append(cur.Listen, strings.Join(f[1:], " "))
	case len(f) > 1 && f[0] == "root" && cur.Root == "":
		cur.Root = f[1]
	case len(f) > 1 && (f[0] == "proxy_pass" || f[0] == "fastcgi_pass") && cur.Upstream == "":
		cur.Upstream = f[1]
	}
}

var apacheVhost = regexp.MustCompile(`^\s*(?:port (\d+) namevhost|\*:(\d+))\s+(\S+)\s+\(`)
var apacheAlias = regexp.MustCompile(`^\s*alias\s+(\S+)`)

func parseApache(out string) []report.Site {
	var sites []report.Site
	for _, line := range strings.Split(out, "\n") {
		if m := apacheVhost.FindStringSubmatch(line); m != nil {
			port := m[1] + m[2]
			sites = append(sites, report.Site{Server: "apache", Names: []string{m[3]}, Listen: []string{port}})
		} else if m := apacheAlias.FindStringSubmatch(line); m != nil && len(sites) > 0 {
			sites[len(sites)-1].Names = append(sites[len(sites)-1].Names, m[1])
		}
	}
	return sites
}
