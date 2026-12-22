package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"syscall"

	"github.com/swiftmade/spar-agent/internal/report"
)

type runtimeKind struct {
	name    string
	binary  *regexp.Regexp // matched against the executable's file name
	args    []string
	version *regexp.Regexp
}

// Runtimes the agent knows how to ask for a version. Only processes on the host itself: containers are
// judged by their images.
var runtimeKinds = []runtimeKind{
	{"php", regexp.MustCompile(`^php(-fpm|-cgi)?[0-9.]*$`), []string{"-v"}, regexp.MustCompile(`PHP (\d+\.\d+\.\d+)`)},
	{"nodejs", regexp.MustCompile(`^node(js)?$`), []string{"--version"}, regexp.MustCompile(`v(\d+\.\d+\.\d+)`)},
	{"python", regexp.MustCompile(`^python[0-9.]*$`), []string{"-V"}, regexp.MustCompile(`Python (\d+\.\d+\.\d+)`)},
	{"ruby", regexp.MustCompile(`^ruby[0-9.]*$`), []string{"-v"}, regexp.MustCompile(`ruby (\d+\.\d+\.\d+)`)},
	{"java", regexp.MustCompile(`^java$`), []string{"-version"}, regexp.MustCompile(`version "(\d+(?:\.\d+)*)`)},
	{"nginx", regexp.MustCompile(`^nginx$`), []string{"-v"}, regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)},
	{"apache", regexp.MustCompile(`^(apache2|httpd)$`), []string{"-v"}, regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)},
	{"mariadb", regexp.MustCompile(`^(mariadbd|mysqld)$`), []string{"--version"}, regexp.MustCompile(`(\d+\.\d+\.\d+)-MariaDB`)},
	{"mysql", regexp.MustCompile(`^mysqld$`), []string{"--version"}, regexp.MustCompile(`Ver (\d+\.\d+\.\d+)`)},
	{"postgresql", regexp.MustCompile(`^postgres$`), []string{"--version"}, regexp.MustCompile(`(\d+\.\d+)`)},
	{"redis", regexp.MustCompile(`^redis-(server|check-rdb)$`), []string{"--version"}, regexp.MustCompile(`v=(\d+\.\d+\.\d+)`)},
	{"mongodb", regexp.MustCompile(`^mongod$`), []string{"--version"}, regexp.MustCompile(`db version v(\d+\.\d+\.\d+)`)},
}

func (s Sys) Runtimes(ctx context.Context, procs []proc) []report.Runtime {
	type group struct {
		kind     runtimeKind
		users    map[string]bool
		count    int
		replaced bool
	}
	groups := map[string]*group{} // by executable path
	for _, p := range procs {
		if p.Exe == "" || p.Container != "" {
			continue
		}
		base := filepath.Base(p.Exe)
		for _, k := range runtimeKinds {
			if k.binary.MatchString(base) {
				g := groups[p.Exe]
				if g == nil {
					g = &group{kind: k, users: map[string]bool{}}
					groups[p.Exe] = g
				}
				g.users[p.User] = true
				g.count++
				g.replaced = g.replaced || p.Replaced
				break
			}
		}
	}
	// Processes whose executable is unreadable (no ptrace rights, e.g. inside a container) are matched by
	// name instead: nginx and php-fpm workers run as another user than their root master.
	for _, p := range procs {
		if p.Exe != "" || p.Container != "" || p.Comm == "" {
			continue
		}
		for path, g := range groups {
			if base := filepath.Base(path); base == p.Comm || (len(base) > 15 && base[:15] == p.Comm) {
				g.users[p.User] = true
				g.count++
				break
			}
		}
	}
	var out []report.Runtime
	for path, g := range groups {
		if g.replaced {
			// What is on disk now is not what runs: likely upgraded, and waiting for a restart.
			out = append(out, report.Runtime{Name: g.kind.name, Path: path, Users: sorted(g.users), Processes: g.count, RestartPending: true, Note: "replaced on disk since it started: restart it to run the new version"})
			continue
		}
		if err := s.trusted(path); err != nil {
			// Not run: the agent runs as root, and running another user's program would hand them root.
			out = append(out, report.Runtime{Name: g.kind.name, Path: path, Users: sorted(g.users), Processes: g.count, Note: err.Error()})
			continue
		}
		out = append(out, s.identify(ctx, path, g.kind, g.users, g.count))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Path < out[j].Name+out[j].Path })
	return out
}

// identify asks the binary for its version. mysqld may be MariaDB, so its output decides the name.
func (s Sys) identify(ctx context.Context, path string, k runtimeKind, users map[string]bool, count int) report.Runtime {
	run := path
	// Debian's redis-server is a link to redis-check-rdb, which acts as the server only under that name.
	if filepath.Base(path) == "redis-check-rdb" {
		if alt := filepath.Join(filepath.Dir(path), "redis-server"); s.trusted(alt) == nil {
			run = alt
		}
	}
	out, _ := s.Run(ctx, run, k.args...)
	name, version := k.name, ""
	if m := k.version.FindStringSubmatch(out); m != nil {
		version = m[1]
	}
	if k.name == "mariadb" && version == "" {
		for _, alt := range runtimeKinds {
			if alt.name == "mysql" {
				if m := alt.version.FindStringSubmatch(out); m != nil {
					name, version = "mysql", m[1]
				}
			}
		}
	}
	return report.Runtime{Name: name, Version: version, Path: path, Users: sorted(users), Processes: count}
}

func sorted(set map[string]bool) []string {
	var out []string
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// trusted reports why a binary must not be run as root to ask its version: unless it and every directory
// above it belong to root and only root can write them, another user could have put it there. Symlinks
// on the way must belong to root too, and what they point to passes the same test.
func (s Sys) trusted(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("not run to ask its version: relative path")
	}
	if err := s.rootOnly(path); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(s.path(path))
	if err != nil {
		return fmt.Errorf("not run to ask its version: %v", err)
	}
	rel, _ := filepath.Rel(s.path("/"), real)
	return s.rootOnly("/" + rel)
}

func (s Sys) rootOnly(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(s.path(p))
		if err != nil {
			return fmt.Errorf("not run to ask its version: %v", err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		symlink := info.Mode()&os.ModeSymlink != 0 // a link's own permission bits mean nothing
		if !ok || st.Uid != 0 || (!symlink && info.Mode().Perm()&0o022 != 0) {
			return fmt.Errorf("not run to ask its version: %s is not owned and writable by root only", p)
		}
		if p == "/" {
			return nil
		}
	}
}
