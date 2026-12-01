// Package config loads server configuration from flags and environment
// variables. Every flag has a VALIDTHRU_* environment equivalent; flags take
// precedence over the environment.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds server settings.
type Config struct {
	Listen      string
	DataDir     string
	DBPath      string
	BaseURL     string
	TLSCertFile string
	TLSKeyFile  string

	AdminUsername string
	AdminPassword string

	LogLevel  string
	LogFormat string

	ExtraCAFile        string
	ScanConcurrency    int
	ScanTimeout        time.Duration
	MinMonitorInterval time.Duration

	WebhookWorkers      int
	WebhookBlockPrivate bool

	TrustProxyHeaders bool
	SecureCookies     string // "auto", "true", "false"
	SessionTTL        time.Duration

	EventRetention    time.Duration
	DeliveryRetention time.Duration
	SweepInterval     time.Duration
}

// CookiesSecure resolves the SecureCookies setting.
func (c *Config) CookiesSecure() bool {
	switch strings.ToLower(c.SecureCookies) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	}
	return c.TLSCertFile != "" || strings.HasPrefix(c.BaseURL, "https://")
}

// Load parses args (without the program name) using env as fallback.
func Load(args []string, getenv func(string) string, stderr io.Writer) (*Config, error) {
	c := &Config{}
	fs := flag.NewFlagSet("validthru", flag.ContinueOnError)
	fs.SetOutput(stderr)

	str := func(p *string, name, def, usage string) {
		fs.StringVar(p, name, envOr(getenv, name, def), usage+" (env "+envName(name)+")")
	}
	integer := func(p *int, name string, def int, usage string) {
		v := def
		if s := getenv(envName(name)); s != "" {
			if n, err := strconv.Atoi(s); err == nil {
				v = n
			}
		}
		fs.IntVar(p, name, v, usage+" (env "+envName(name)+")")
	}
	boolean := func(p *bool, name string, def bool, usage string) {
		v := def
		if s := getenv(envName(name)); s != "" {
			if b, err := strconv.ParseBool(s); err == nil {
				v = b
			}
		}
		fs.BoolVar(p, name, v, usage+" (env "+envName(name)+")")
	}
	duration := func(p *time.Duration, name string, def time.Duration, usage string) {
		v := def
		if s := getenv(envName(name)); s != "" {
			if d, err := parseDuration(s); err == nil {
				v = d
			}
		}
		fs.Var(&durationValue{p: p}, name, usage+" (env "+envName(name)+", default "+def.String()+")")
		*p = v
	}

	str(&c.Listen, "listen", ":8080", "HTTP listen address")
	str(&c.DataDir, "data-dir", "./data", "directory for the database")
	str(&c.DBPath, "db", "", "SQLite database path (default <data-dir>/validthru.db)")
	str(&c.BaseURL, "base-url", "", "public URL of the dashboard, used in notification links, e.g. https://certs.example.com")
	str(&c.TLSCertFile, "tls-cert", "", "serve HTTPS with this certificate file")
	str(&c.TLSKeyFile, "tls-key", "", "private key for -tls-cert")
	str(&c.AdminUsername, "admin-username", "admin", "username for the bootstrap admin account")
	str(&c.AdminPassword, "admin-password", "", "create the bootstrap admin with this password if no users exist")
	str(&c.LogLevel, "log-level", "info", "log level: debug, info, warn, error")
	str(&c.LogFormat, "log-format", "text", "log format: text or json")
	str(&c.ExtraCAFile, "extra-ca-file", "", "PEM bundle of additional CAs trusted when verifying monitored endpoints")
	integer(&c.ScanConcurrency, "scan-concurrency", 10, "maximum concurrent endpoint scans")
	duration(&c.ScanTimeout, "scan-timeout", 10*time.Second, "timeout for a single endpoint scan")
	duration(&c.MinMonitorInterval, "min-monitor-interval", time.Minute, "smallest allowed monitor interval")
	integer(&c.WebhookWorkers, "webhook-workers", 4, "concurrent webhook deliveries")
	boolean(&c.WebhookBlockPrivate, "webhook-block-private", false, "refuse webhook deliveries to private/loopback addresses")
	boolean(&c.TrustProxyHeaders, "trust-proxy-headers", false, "trust X-Forwarded-For / X-Real-IP (only behind a reverse proxy)")
	str(&c.SecureCookies, "secure-cookies", "auto", "set the Secure cookie flag: auto, true or false")
	duration(&c.SessionTTL, "session-ttl", 7*24*time.Hour, "dashboard session lifetime")
	duration(&c.EventRetention, "event-retention", 365*24*time.Hour, "how long to keep certificate history")
	duration(&c.DeliveryRetention, "delivery-retention", 30*24*time.Hour, "how long to keep webhook delivery logs")
	duration(&c.SweepInterval, "sweep-interval", 5*time.Minute, "how often expiry and agent liveness are re-evaluated")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if c.DBPath == "" {
		c.DBPath = filepath.Join(c.DataDir, "validthru.db")
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	return c, c.Validate()
}

// Validate checks for invalid combinations.
func (c *Config) Validate() error {
	var errs []error
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("-tls-cert and -tls-key must be set together"))
	}
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("-base-url must be an absolute http(s) URL, got %q", c.BaseURL))
		}
	}
	if c.ScanConcurrency < 1 || c.ScanConcurrency > 1000 {
		errs = append(errs, errors.New("-scan-concurrency must be between 1 and 1000"))
	}
	if c.WebhookWorkers < 1 || c.WebhookWorkers > 100 {
		errs = append(errs, errors.New("-webhook-workers must be between 1 and 100"))
	}
	if c.ScanTimeout < time.Second {
		errs = append(errs, errors.New("-scan-timeout must be at least 1s"))
	}
	if c.MinMonitorInterval < 10*time.Second {
		errs = append(errs, errors.New("-min-monitor-interval must be at least 10s"))
	}
	if c.SessionTTL < time.Minute {
		errs = append(errs, errors.New("-session-ttl must be at least 1m"))
	}
	if c.SweepInterval < 10*time.Second {
		errs = append(errs, errors.New("-sweep-interval must be at least 10s"))
	}
	switch c.LogFormat {
	case "text", "json":
	default:
		errs = append(errs, fmt.Errorf("-log-format must be text or json, got %q", c.LogFormat))
	}
	if c.AdminPassword != "" && len(c.AdminPassword) < 8 {
		errs = append(errs, errors.New("-admin-password must be at least 8 characters"))
	}
	return errors.Join(errs...)
}

func envName(flagName string) string {
	return "VALIDTHRU_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

func envOr(getenv func(string) string, name, def string) string {
	if v := getenv(envName(name)); v != "" {
		return v
	}
	return def
}

// parseDuration extends time.ParseDuration with a "d" (days) unit.
func parseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

type durationValue struct{ p *time.Duration }

func (d *durationValue) String() string {
	if d.p == nil {
		return ""
	}
	return d.p.String()
}

func (d *durationValue) Set(s string) error {
	v, err := parseDuration(s)
	if err != nil {
		return err
	}
	*d.p = v
	return nil
}

// Getenv is os.Getenv, exposed for main.
var Getenv = os.Getenv
