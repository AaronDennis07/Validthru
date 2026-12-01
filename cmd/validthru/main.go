// Command validthru runs the Validthru server: dashboard, API, endpoint
// scanner, alert engine and webhook dispatcher.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/config"
	"github.com/AaronDennis07/Validthru/internal/monitor"
	"github.com/AaronDennis07/Validthru/internal/server"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
	"github.com/AaronDennis07/Validthru/internal/version"
	"github.com/AaronDennis07/Validthru/internal/webhook"
	"github.com/AaronDennis07/Validthru/web"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-version":
			fmt.Println("validthru", version.String())
			return
		case "reset-password":
			os.Exit(resetPassword(os.Args[2:]))
		case "healthcheck":
			os.Exit(healthcheck())
		}
	}
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "validthru:", err)
		os.Exit(1)
	}
}

func newLogger(level, format string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lv}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func run(args []string) error {
	cfg, err := config.Load(args, config.Getenv, os.Stderr)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)
	log.Info("starting validthru", "version", version.Version, "commit", version.Commit)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(filepath.Dir(cfg.DBPath), 0o750); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	log.Info("database ready", "path", cfg.DBPath)

	var extraCA []byte
	if cfg.ExtraCAFile != "" {
		extraCA, err = os.ReadFile(cfg.ExtraCAFile)
		if err != nil {
			return fmt.Errorf("read extra CA file: %w", err)
		}
	}
	roots, err := certinfo.LoadPool(true, extraCA)
	if err != nil {
		return fmt.Errorf("load trust store: %w", err)
	}

	disp := webhook.NewDispatcher(st, log.With("component", "webhook"), cfg.WebhookWorkers, cfg.WebhookBlockPrivate)
	eng := &alert.Engine{Store: st, Log: log.With("component", "alert"), BaseURL: cfg.BaseURL, Notify: disp.Wake}
	sch := &monitor.Scheduler{
		Store: st, Engine: eng, Log: log.With("component", "scanner"), Concurrency: cfg.ScanConcurrency,
		Scanner: &tlsscan.Scanner{Roots: roots, Timeout: cfg.ScanTimeout},
	}
	srv := server.New(cfg, st, eng, sch, disp, log, web.Assets())
	if err := srv.EnsureBootstrapAdmin(ctx); err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	if n, err := st.CountUsers(ctx); err == nil && n == 0 {
		log.Warn("no users exist yet: open the dashboard to create the first admin account, " +
			"or set VALIDTHRU_ADMIN_PASSWORD")
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	var wg sync.WaitGroup
	bg, cancelBG := context.WithCancel(context.Background())
	for _, job := range []func(context.Context){sch.Run, disp.Run, srv.RunJobs} {
		wg.Add(1)
		go func(f func(context.Context)) {
			defer wg.Done()
			f(bg)
		}(job)
	}

	errCh := make(chan error, 1)
	go func() {
		scheme := "http"
		if cfg.TLSCertFile != "" {
			scheme = "https"
		}
		log.Info("listening", "addr", cfg.Listen, "scheme", scheme)
		var err error
		if cfg.TLSCertFile != "" {
			err = httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutdown requested")
	case err := <-errCh:
		runErr = err
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		log.Error("http shutdown", "err", err)
	}
	cancelBG()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-shutCtx.Done():
		log.Warn("background jobs did not stop in time")
	}
	log.Info("stopped")
	return runErr
}

// resetPassword is an offline recovery command:
//
//	validthru reset-password -db ./data/validthru.db -username admin
//
// The new password is read from VALIDTHRU_NEW_PASSWORD or stdin.
func resetPassword(args []string) int {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	db := fs.String("db", "./data/validthru.db", "database path")
	username := fs.String("username", "admin", "user whose password to reset (created if missing)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pw := os.Getenv("VALIDTHRU_NEW_PASSWORD")
	if pw == "" {
		fmt.Fprint(os.Stderr, "New password: ")
		var line string
		if _, err := fmt.Fscanln(os.Stdin, &line); err != nil {
			fmt.Fprintln(os.Stderr, "\nread password:", err)
			return 1
		}
		pw = strings.TrimSpace(line)
	}
	if len(pw) < 8 || len(pw) > 72 {
		fmt.Fprintln(os.Stderr, "password must be 8-72 characters")
		return 1
	}
	ctx := context.Background()
	st, err := store.Open(ctx, *db)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer st.Close()
	hash, err := server.HashPassword(pw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	u, err := st.UserByUsername(ctx, *username)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if _, err := st.CreateUser(ctx, *username, hash); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("created user %q\n", *username)
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		return 1
	default:
		if err := st.UpdateUserPassword(ctx, u.ID, hash, ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("password for %q updated; all sessions revoked\n", u.Username)
	}
	return 0
}

// healthcheck probes /readyz on the local listener. It exists because the
// distroless container image has no shell or curl for HEALTHCHECK.
func healthcheck() int {
	listen := os.Getenv("VALIDTHRU_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid VALIDTHRU_LISTEN:", err)
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	client := &http.Client{Timeout: 5 * time.Second}
	if os.Getenv("VALIDTHRU_TLS_CERT") != "" {
		scheme = "https"
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // local liveness probe
	}
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "unhealthy: status", resp.StatusCode)
		return 1
	}
	return 0
}
