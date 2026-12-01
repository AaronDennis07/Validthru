package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/AaronDennis07/Validthru/internal/api"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/version"
)

// Agent periodically collects and reports certificates.
type Agent struct {
	Cfg       *Config
	Log       *slog.Logger
	Collector *Collector
	client    *http.Client
}

// New builds an agent from configuration.
func New(cfg *Config, log *slog.Logger) (*Agent, error) {
	col, err := NewCollector(cfg, log)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.ServerTLS.CAFile != "" {
		b, err := os.ReadFile(cfg.ServerTLS.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read server CA: %w", err)
		}
		pool, err := certinfo.LoadPool(true, b)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ServerTLS.InsecureSkipVerify {
		log.Warn("server_tls.insecure_skip_verify is enabled; the connection to the server is not authenticated")
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-in for lab setups
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	return &Agent{
		Cfg: cfg, Log: log, Collector: col,
		client: &http.Client{Transport: tr, Timeout: 2 * time.Minute},
	}, nil
}

// Report builds the report payload from a fresh collection.
func (a *Agent) Report(ctx context.Context) *api.AgentReport {
	host, _ := os.Hostname()
	certs := a.Collector.Collect(ctx)
	if certs == nil {
		certs = []api.ObservedCert{}
	}
	return &api.AgentReport{
		Agent: api.AgentInfo{
			Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version.Version, Labels: a.Cfg.Labels,
		},
		Interval:     int(time.Duration(a.Cfg.Interval).Seconds()),
		Certificates: certs,
	}
}

// errPermanent marks errors that retrying will not fix.
type errPermanent struct{ error }

func (e errPermanent) Unwrap() error { return e.error }

// Send posts a report to the server.
func (a *Agent) Send(ctx context.Context, rep *api.AgentReport) (*api.AgentReportResponse, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err := json.NewEncoder(gz).Encode(rep); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Cfg.ServerURL+api.AgentReportPath, &buf)
	if err != nil {
		return nil, errPermanent{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+a.Cfg.Token)
	req.Header.Set("User-Agent", version.UserAgent("Agent"))

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		err := fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, e.Error)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, errPermanent{fmt.Errorf("%w (is the agent token correct and not rotated?)", err)}
		}
		return nil, err
	}
	var out api.AgentReportResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode server response: %w", err)
	}
	return &out, nil
}

// RunOnce collects and sends a single report.
func (a *Agent) RunOnce(ctx context.Context) error {
	start := time.Now()
	rep := a.Report(ctx)
	errs := 0
	for _, c := range rep.Certificates {
		if c.Error != "" {
			errs++
		}
	}
	resp, err := a.Send(ctx, rep)
	if err != nil {
		return err
	}
	a.Log.Info("report sent", "certificates", len(rep.Certificates), "with_errors", errs,
		"accepted", resp.Accepted, "rejected", resp.Rejected, "duration", time.Since(start).Round(time.Millisecond))
	return nil
}

// Run reports on every interval until ctx is cancelled. Failed reports are
// retried with exponential backoff, capped at the interval.
func (a *Agent) Run(ctx context.Context) error {
	interval := time.Duration(a.Cfg.Interval)
	backoff := 15 * time.Second
	for {
		err := a.RunOnce(ctx)
		wait := interval + time.Duration(rand.Int64N(int64(interval/20)+1))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var perm errPermanent
			if errors.As(err, &perm) {
				a.Log.Error("report rejected", "err", err)
			} else {
				a.Log.Warn("report failed; retrying", "err", err, "retry_in", backoff)
			}
			wait = backoff
			backoff = min(backoff*2, interval)
		} else {
			backoff = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
