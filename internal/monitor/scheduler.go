// Package monitor schedules and runs TLS scans of server-side monitors.
package monitor

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

// Scheduler periodically scans due monitors.
type Scheduler struct {
	Store       *store.Store
	Engine      *alert.Engine
	Scanner     *tlsscan.Scanner
	Log         *slog.Logger
	Concurrency int
	// RetryDelay is the pause before retrying a failed scan once. Transient
	// network blips are common; a single retry avoids noisy alerts.
	RetryDelay time.Duration

	wake chan struct{}
	once sync.Once
}

func (s *Scheduler) init() {
	s.once.Do(func() {
		s.wake = make(chan struct{}, 1)
		if s.Concurrency <= 0 {
			s.Concurrency = 10
		}
		if s.RetryDelay == 0 {
			s.RetryDelay = 3 * time.Second
		}
	})
}

// Wake triggers an immediate scheduling pass.
func (s *Scheduler) Wake() {
	s.init()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run schedules scans until ctx is cancelled. In-flight scans are allowed
// to finish before Run returns.
func (s *Scheduler) Run(ctx context.Context) {
	s.init()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	sem := make(chan struct{}, s.Concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()

	lease := 3*s.timeout() + s.RetryDelay + 30*time.Second
	for {
		for ctx.Err() == nil {
			free := s.Concurrency - len(sem)
			if free <= 0 {
				break
			}
			due, err := s.Store.ClaimDueMonitors(ctx, free, lease)
			if err != nil {
				if ctx.Err() == nil {
					s.Log.Error("claim due monitors", "err", err)
				}
				break
			}
			if len(due) == 0 {
				break
			}
			for _, m := range due {
				sem <- struct{}{}
				wg.Add(1)
				go func(m store.Monitor) {
					defer wg.Done()
					defer func() { <-sem }()
					if _, err := s.ScanAndRecord(context.WithoutCancel(ctx), &m); err != nil {
						s.Log.Error("record scan", "monitor", m.Name, "err", err)
					}
				}(m)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
	}
}

func (s *Scheduler) timeout() time.Duration {
	if s.Scanner.Timeout > 0 {
		return s.Scanner.Timeout
	}
	return 10 * time.Second
}

// ScanAndRecord scans one monitor, stores the observation, evaluates alerts
// and schedules the next scan.
func (s *Scheduler) ScanAndRecord(ctx context.Context, m *store.Monitor) (*store.Certificate, error) {
	s.init()
	target := tlsscan.Target{Host: m.Host, Port: m.Port, ServerName: m.ServerName, Protocol: tlsscan.Protocol(m.Protocol)}
	res, err := s.Scanner.Scan(ctx, target)
	if err != nil {
		select {
		case <-time.After(s.RetryDelay):
			res, err = s.Scanner.Scan(ctx, target)
		case <-ctx.Done():
		}
	}

	obs := store.Observation{
		SourceKind:   store.SourceMonitor,
		SourceID:     m.ID,
		Location:     store.MonitorLocation(m),
		LocationKind: "endpoint",
		Labels:       m.Labels,
	}
	if err != nil {
		obs.Error = err.Error()
		s.Log.Warn("scan failed", "monitor", m.Name, "target", target.Address(), "err", err)
	} else {
		info := certinfo.Extract(res.Chain[0])
		chainValid := res.Verification.ChainValid
		obs.Info = &info
		obs.PEMChain = certinfo.EncodePEM(res.Chain)
		obs.ChainValid = &chainValid
		obs.ChainError = res.Verification.ChainError
		obs.HostnameValid = res.Verification.HostnameValid
		obs.HostnameError = res.Verification.HostnameError
		obs.TLSVersion = res.TLSVersion
		s.Log.Debug("scan ok", "monitor", m.Name, "expires", info.NotAfter, "duration", res.Duration)
	}

	cert, change, recErr := s.Store.RecordObservation(ctx, obs)
	next := time.Now().Add(time.Duration(m.IntervalSeconds)*time.Second + jitter(m.IntervalSeconds))
	if schedErr := s.Store.CompleteMonitorScan(ctx, m.ID, next); schedErr != nil {
		s.Log.Error("schedule next scan", "monitor", m.Name, "err", schedErr)
	}
	if recErr != nil {
		return nil, recErr
	}
	if s.Engine != nil {
		if err := s.Engine.CertificateObserved(ctx, cert, change); err != nil {
			s.Log.Error("evaluate alerts", "monitor", m.Name, "err", err)
		}
	}
	return cert, nil
}

// jitter spreads scans out so monitors created together do not stay in
// lock-step: up to 5% of the interval, capped at 2 minutes.
func jitter(intervalSeconds int) time.Duration {
	maxJ := time.Duration(intervalSeconds) * time.Second / 20
	if maxJ > 2*time.Minute {
		maxJ = 2 * time.Minute
	}
	if maxJ <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(maxJ)))
}
