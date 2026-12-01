// Package server implements the Validthru HTTP API, dashboard hosting and
// background jobs.
package server

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/config"
	"github.com/AaronDennis07/Validthru/internal/monitor"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/webhook"
)

// Server wires the HTTP layer to the domain services.
type Server struct {
	Cfg        *config.Config
	Store      *store.Store
	Engine     *alert.Engine
	Scheduler  *monitor.Scheduler
	Dispatcher *webhook.Dispatcher
	Log        *slog.Logger
	Static     fs.FS // dashboard assets; nil disables the UI

	loginLimiter *rateLimiter
	now          func() time.Time
}

// New constructs a Server.
func New(cfg *config.Config, st *store.Store, eng *alert.Engine, sch *monitor.Scheduler, disp *webhook.Dispatcher,
	log *slog.Logger, static fs.FS) *Server {
	return &Server{
		Cfg: cfg, Store: st, Engine: eng, Scheduler: sch, Dispatcher: disp, Log: log, Static: static,
		loginLimiter: newRateLimiter(10, 5*time.Minute),
		now:          time.Now,
	}
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Probes.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)

	// Authentication.
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)

	// Agent ingestion (agent token auth).
	mux.HandleFunc("POST /api/v1/agent/report", s.handleAgentReport)

	// Authenticated API.
	a := func(pattern string, h func(http.ResponseWriter, *http.Request, *principal)) {
		mux.Handle(pattern, s.requireAuth(h))
	}
	a("GET /api/v1/meta", s.handleMeta)
	a("GET /api/v1/me", s.handleMe)
	a("PUT /api/v1/me/password", s.handleChangePassword)
	a("GET /api/v1/overview", s.handleOverview)

	a("GET /api/v1/certificates", s.handleListCertificates)
	a("GET /api/v1/certificates/{id}", s.handleGetCertificate)
	a("GET /api/v1/certificates/{id}/pem", s.handleCertificatePEM)

	a("GET /api/v1/monitors", s.handleListMonitors)
	a("POST /api/v1/monitors", s.handleCreateMonitor)
	a("POST /api/v1/monitors/bulk", s.handleBulkCreateMonitors)
	a("GET /api/v1/monitors/{id}", s.handleGetMonitor)
	a("PUT /api/v1/monitors/{id}", s.handleUpdateMonitor)
	a("DELETE /api/v1/monitors/{id}", s.handleDeleteMonitor)
	a("POST /api/v1/monitors/{id}/scan", s.handleScanMonitor)

	a("GET /api/v1/agents", s.handleListAgents)
	a("POST /api/v1/agents", s.handleCreateAgent)
	a("PUT /api/v1/agents/{id}", s.handleUpdateAgent)
	a("DELETE /api/v1/agents/{id}", s.handleDeleteAgent)
	a("POST /api/v1/agents/{id}/rotate-token", s.handleRotateAgentToken)

	a("GET /api/v1/webhooks", s.handleListWebhooks)
	a("POST /api/v1/webhooks", s.handleCreateWebhook)
	a("GET /api/v1/webhooks/{id}", s.handleGetWebhook)
	a("PUT /api/v1/webhooks/{id}", s.handleUpdateWebhook)
	a("DELETE /api/v1/webhooks/{id}", s.handleDeleteWebhook)
	a("POST /api/v1/webhooks/{id}/test", s.handleTestWebhook)
	a("GET /api/v1/deliveries", s.handleListDeliveries)
	a("GET /api/v1/deliveries/{id}", s.handleGetDelivery)
	a("POST /api/v1/deliveries/{id}/retry", s.handleRetryDelivery)

	a("GET /api/v1/settings", s.handleGetSettings)
	a("PUT /api/v1/settings", s.handleUpdateSettings)
	a("GET /api/v1/users", s.handleListUsers)
	a("POST /api/v1/users", s.handleCreateUser)
	a("DELETE /api/v1/users/{id}", s.handleDeleteUser)
	a("GET /api/v1/tokens", s.handleListTokens)
	a("POST /api/v1/tokens", s.handleCreateToken)
	a("DELETE /api/v1/tokens/{id}", s.handleDeleteToken)

	// Catch-all: unknown API routes get a JSON 404; everything else is the
	// dashboard.
	var static http.Handler = http.NotFoundHandler()
	if s.Static != nil {
		static = s.staticHandler()
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "no such API endpoint")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		static.ServeHTTP(w, r)
	})

	var h http.Handler = mux
	h = s.csrfProtect(h)
	h = securityHeaders(h)
	h = s.logRequests(h)
	h = recoverPanics(s.Log, h)
	return h
}

// RunJobs starts periodic maintenance and blocks until ctx is done.
func (s *Server) RunJobs(ctx context.Context) {
	sweep := time.NewTicker(s.Cfg.SweepInterval)
	prune := time.NewTicker(6 * time.Hour)
	defer sweep.Stop()
	defer prune.Stop()

	// Initial pass shortly after start so a restart does not delay alerts.
	initial := time.NewTimer(15 * time.Second)
	defer initial.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-initial.C:
			s.runSweep(ctx)
			s.runPrune(ctx)
		case <-sweep.C:
			s.runSweep(ctx)
		case <-prune.C:
			s.runPrune(ctx)
		}
	}
}

func (s *Server) runSweep(ctx context.Context) {
	start := time.Now()
	if err := s.Engine.Sweep(ctx); err != nil && ctx.Err() == nil {
		s.Log.Error("alert sweep failed", "err", err)
		return
	}
	s.Log.Debug("alert sweep complete", "duration", time.Since(start))
}

func (s *Server) runPrune(ctx context.Context) {
	if err := s.Store.Prune(ctx, s.Cfg.EventRetention, s.Cfg.DeliveryRetention); err != nil && ctx.Err() == nil {
		s.Log.Error("prune failed", "err", err)
	}
	s.loginLimiter.cleanup()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": "database unreachable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}
