package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// proc is a running process, as far as the agent needs to know it.
type proc struct {
	PID       int
	Comm      string
	Exe       string // empty when unreadable (kernel threads, other users without root)
	Replaced  bool   // the executable was deleted or replaced on disk since the process started
	User      string
	Container string
	Sockets   []string // socket inodes
}

var containerID = regexp.MustCompile(`(?:docker[-/]|containerd[-/]|cri-containerd[-:]|libpod-|/)([0-9a-f]{64})`)

// processes reads /proc. Without root, other users' exe and fds are unreadable; those fields stay empty.
func (s Sys) processes() []proc {
	users := s.users()
	entries, _ := os.ReadDir(s.path("proc"))
	var out []proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("proc", e.Name())
		p := proc{PID: pid}
		if c, err := s.read(filepath.Join(dir, "comm")); err == nil {
			p.Comm = strings.TrimSpace(c)
		}
		if exe, err := os.Readlink(s.path(filepath.Join(dir, "exe"))); err == nil {
			p.Exe = strings.TrimSuffix(exe, " (deleted)")
			p.Replaced = p.Exe != exe
		}
		if st, err := s.read(filepath.Join(dir, "status")); err == nil {
			for _, line := range strings.Split(st, "\n") {
				if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
					if f := strings.Fields(rest); len(f) > 0 {
						p.User = users[f[0]]
						if p.User == "" {
							p.User = f[0]
						}
					}
				}
			}
		}
		if cg, err := s.read(filepath.Join(dir, "cgroup")); err == nil {
			if m := containerID.FindStringSubmatch(cg); m != nil {
				p.Container = m[1][:12]
			}
		}
		fds, _ := os.ReadDir(s.path(filepath.Join(dir, "fd")))
		for _, fd := range fds {
			if target, err := os.Readlink(s.path(filepath.Join(dir, "fd", fd.Name()))); err == nil {
				if inode, ok := strings.CutPrefix(target, "socket:["); ok {
					p.Sockets = append(p.Sockets, strings.TrimSuffix(inode, "]"))
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// users maps uid to name from /etc/passwd.
func (s Sys) users() map[string]string {
	m := map[string]string{}
	text, _ := s.read("etc/passwd")
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, ":")
		if len(f) > 2 {
			m[f[2]] = f[0]
		}
	}
	return m
}
