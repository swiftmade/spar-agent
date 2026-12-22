// Package send delivers a report to spar.
package send

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/swiftmade/spar-agent/internal/maintenance"
	"github.com/swiftmade/spar-agent/internal/report"
)

// Reply is spar's answer to a report: the maintenance window set for this host in spar, if any.
type Reply struct {
	Maintenance *maintenance.Window `json:"maintenance"`
}

// Window asks spar for this host's current maintenance window, without sending a report.
func Window(ctx context.Context, server, key string) (*maintenance.Window, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(server, "/")+"/api/agent/maintenance", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("spar answered %s", res.Status)
	}
	var reply Reply
	if err := json.Unmarshal(answer, &reply); err != nil {
		return nil, err
	}
	return reply.Maintenance, nil
}

// Report posts the report, gzipped, to <server>/api/agent/report with the host's key, and returns spar's reply.
func Report(ctx context.Context, server, key string, r report.Report) (Reply, error) {
	var reply Reply
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	if err := json.NewEncoder(zw).Encode(r); err != nil {
		return reply, err
	}
	if err := zw.Close(); err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(server, "/")+"/api/agent/report", &body)
	if err != nil {
		return reply, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "spar-agent/"+r.AgentVersion)
	res, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return reply, err
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	if res.StatusCode >= 300 {
		return reply, fmt.Errorf("spar answered %s: %s", res.Status, strings.TrimSpace(string(answer)))
	}
	// An older spar answers with no body: no window.
	if len(strings.TrimSpace(string(answer))) > 0 {
		if err := json.Unmarshal(answer, &reply); err != nil {
			return reply, fmt.Errorf("spar's reply: %w", err)
		}
	}
	return reply, nil
}
