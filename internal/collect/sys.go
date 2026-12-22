// Package collect gathers facts about the host the agent runs on. Every collector reads files under
// Sys.Root and runs commands through Sys.Run, so tests can point them at fixtures.
package collect

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Sys struct {
	// Root is "/" on a real host.
	Root string
	// Run runs a command and returns its combined output. Missing commands return ErrNotFound.
	Run func(ctx context.Context, name string, args ...string) (string, error)
}

var ErrNotFound = errors.New("not installed")

func Host() Sys {
	return Sys{Root: "/", Run: run}
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil && !strings.HasPrefix(name, "/") {
		return "", ErrNotFound
	}
	if path == "" {
		path = name
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	return out.String(), err
}

func (s Sys) path(p string) string { return filepath.Join(s.Root, p) }

func (s Sys) read(p string) (string, error) {
	b, err := os.ReadFile(s.path(p))
	return string(b), err
}

func (s Sys) exists(p string) bool {
	_, err := os.Stat(s.path(p))
	return err == nil
}
