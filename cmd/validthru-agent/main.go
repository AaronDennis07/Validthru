// Command validthru-agent discovers certificates on private hosts and
// networks and reports them to a Validthru server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AaronDennis07/Validthru/internal/agent"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/version"
)

func main() {
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("validthru-agent", flag.ContinueOnError)
	configPath := fs.String("config", envOr("VALIDTHRU_AGENT_CONFIG", "/etc/validthru/agent.yaml"), "path to the agent config file")
	once := fs.Bool("once", false, "collect and report once, then exit (for cron)")
	dryRun := fs.Bool("dry-run", false, "collect and print what would be reported without sending")
	check := fs.Bool("check", false, "validate the configuration and exit")
	logLevel := fs.String("log-level", envOr("VALIDTHRU_LOG_LEVEL", "info"), "log level: debug, info, warn, error")
	logFormat := fs.String("log-format", envOr("VALIDTHRU_LOG_FORMAT", "text"), "log format: text or json")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion || fs.Arg(0) == "version" {
		fmt.Println("validthru-agent", version.String())
		return 0
	}

	var lv slog.Level
	_ = lv.UnmarshalText([]byte(*logLevel))
	opts := &slog.HandlerOptions{Level: lv}
	var log *slog.Logger
	if *logFormat == "json" {
		log = slog.New(slog.NewJSONHandler(os.Stderr, opts))
	} else {
		log = slog.New(slog.NewTextHandler(os.Stderr, opts))
	}

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		if *dryRun {
			// A dry run only needs sources; tolerate missing server settings.
			if cfg == nil {
				fmt.Fprintln(os.Stderr, "validthru-agent:", err)
				return 1
			}
			log.Warn("configuration incomplete (ignored for dry run)", "err", err)
		} else {
			fmt.Fprintln(os.Stderr, "validthru-agent: invalid configuration:\n", err)
			return 1
		}
	}
	if *check {
		fmt.Printf("configuration OK: %d path sources, %d endpoints, reporting every %s to %s\n",
			len(cfg.Paths), len(cfg.Endpoints), time.Duration(cfg.Interval), cfg.ServerURL)
		return 0
	}

	ag, err := agent.New(cfg, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "validthru-agent:", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *dryRun {
		rep := ag.Report(ctx)
		type row struct {
			Kind     string `json:"kind"`
			Location string `json:"location"`
			Subject  string `json:"subject,omitempty"`
			NotAfter string `json:"not_after,omitempty"`
			Chain    *bool  `json:"chain_valid,omitempty"`
			Error    string `json:"error,omitempty"`
		}
		rows := make([]row, 0, len(rep.Certificates))
		for _, c := range rep.Certificates {
			r := row{Kind: c.Kind, Location: c.Location, Chain: c.ChainValid, Error: c.Error}
			if len(c.PEM) > 0 {
				if certs, err := certinfo.ParseChain([]byte(c.PEM[0])); err == nil {
					info := certinfo.Extract(certs[0])
					r.Subject = info.DisplayName()
					r.NotAfter = info.NotAfter.Format(time.RFC3339)
				}
			}
			rows = append(rows, r)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rows)
		return 0
	}

	log.Info("starting validthru-agent", "version", version.Version, "server", cfg.ServerURL,
		"interval", time.Duration(cfg.Interval).String(), "paths", len(cfg.Paths), "endpoints", len(cfg.Endpoints))
	if *once {
		if err := ag.RunOnce(ctx); err != nil {
			log.Error("report failed", "err", err)
			return 1
		}
		return 0
	}
	if err := ag.Run(ctx); err != nil {
		log.Error("agent stopped", "err", err)
		return 1
	}
	log.Info("agent stopped")
	return 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
