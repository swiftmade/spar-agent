package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/swiftmade/spar-agent/internal/report"
)

// Docker lists running containers through the Docker socket: how each one is run (privileged, host
// network, the Docker socket mounted, its user) and which ports it publishes.
func (s Sys) Docker(ctx context.Context) (*report.Docker, error) {
	sock := s.path("var/run/docker.sock")
	if !fileExists(sock) {
		return nil, nil
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}
	get := func(path string, v any) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("docker %s: %s", path, res.Status)
		}
		return json.NewDecoder(res.Body).Decode(v)
	}
	var version struct{ Version string }
	if err := get("/version", &version); err != nil {
		return nil, err
	}
	var list []struct {
		ID string `json:"Id"`
	}
	if err := get("/containers/json", &list); err != nil {
		return nil, err
	}
	d := &report.Docker{Version: version.Version, Containers: []report.Container{}}
	for _, c := range list {
		var info struct {
			Name   string
			Config struct {
				Image string
				User  string
			}
			HostConfig struct {
				Privileged   bool
				NetworkMode  string
				PortBindings map[string][]struct{ HostIp, HostPort string }
			}
			Mounts []struct{ Source string }
		}
		if err := get("/containers/"+c.ID+"/json", &info); err != nil {
			if strings.Contains(err.Error(), "404") {
				continue // exited between listing and inspecting
			}
			return nil, err
		}
		ct := report.Container{
			ID:          c.ID[:12],
			Name:        strings.TrimPrefix(info.Name, "/"),
			Image:       info.Config.Image,
			Privileged:  info.HostConfig.Privileged,
			NetworkMode: info.HostConfig.NetworkMode,
			User:        info.Config.User,
			Ports:       []report.Port{},
		}
		for _, m := range info.Mounts {
			if strings.HasSuffix(m.Source, "docker.sock") {
				ct.DockerSocket = true
			}
		}
		for spec, bindings := range info.HostConfig.PortBindings {
			port, proto, _ := strings.Cut(spec, "/")
			cp, _ := strconv.Atoi(port)
			for _, b := range bindings {
				hp, _ := strconv.Atoi(b.HostPort)
				ct.Ports = append(ct.Ports, report.Port{HostIP: b.HostIp, HostPort: hp, ContainerPort: cp, Proto: proto})
			}
		}
		d.Containers = append(d.Containers, ct)
	}
	return d, nil
}
