// Package agent implements the Validthru agent, which discovers
// certificates on private hosts and networks and reports them to the
// server.
package agent

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

// Config is the agent configuration file.
type Config struct {
	ServerURL string            `yaml:"server_url"`
	Token     string            `yaml:"token"`
	TokenFile string            `yaml:"token_file"`
	Interval  Duration          `yaml:"interval"`
	Labels    map[string]string `yaml:"labels"`

	// TLS settings for the connection to the Validthru server.
	ServerTLS struct {
		CAFile             string `yaml:"ca_file"`
		InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	} `yaml:"server_tls"`

	// Trust settings used when verifying discovered certificates.
	Trust struct {
		CAFiles     []string `yaml:"ca_files"`
		SystemRoots *bool    `yaml:"system_roots"` // default true
	} `yaml:"trust"`

	Paths     []PathSource     `yaml:"paths"`
	Endpoints []EndpointSource `yaml:"endpoints"`

	ScanTimeout Duration `yaml:"scan_timeout"`
}

// PathSource is a file, directory or glob to scan.
type PathSource struct {
	Path      string            `yaml:"path"`
	Recursive *bool             `yaml:"recursive"` // directories only; default true
	AllCerts  bool              `yaml:"all_certs"` // report every certificate in a file, not just the first
	Verify    bool              `yaml:"verify"`    // verify chains of file certificates (default false)
	Include   []string          `yaml:"include"`   // filename globs; default common certificate extensions
	Exclude   []string          `yaml:"exclude"`   // filename globs to skip
	Labels    map[string]string `yaml:"labels"`
}

// UnmarshalYAML allows a bare string as shorthand for {path: ...}.
func (p *PathSource) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		p.Path = n.Value
		return nil
	}
	type plain PathSource
	return n.Decode((*plain)(p))
}

// EndpointSource is a TLS endpoint reachable from the agent.
type EndpointSource struct {
	Address    string            `yaml:"address"` // host:port
	ServerName string            `yaml:"server_name"`
	Protocol   string            `yaml:"protocol"`
	Labels     map[string]string `yaml:"labels"`
}

// UnmarshalYAML allows a bare "host:port" string.
func (e *EndpointSource) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		e.Address = n.Value
		return nil
	}
	type plain EndpointSource
	return n.Decode((*plain)(e))
}

// Duration is a time.Duration that unmarshals from strings like "1h".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", n.Value, err)
	}
	*d = Duration(v)
	return nil
}

// LoadConfig reads and validates a config file. Environment variables
// VALIDTHRU_SERVER_URL and VALIDTHRU_AGENT_TOKEN override the file.
func LoadConfig(path string) (*Config, error) {
	c := &Config{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if v := os.Getenv("VALIDTHRU_SERVER_URL"); v != "" {
		c.ServerURL = v
	}
	if v := os.Getenv("VALIDTHRU_AGENT_TOKEN"); v != "" {
		c.Token = v
	}
	if c.Token == "" && c.TokenFile != "" {
		b, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("read token file: %w", err)
		}
		c.Token = strings.TrimSpace(string(b))
	}
	c.applyDefaults()
	return c, c.Validate()
}

func (c *Config) applyDefaults() {
	if c.Interval == 0 {
		c.Interval = Duration(time.Hour)
	}
	if c.ScanTimeout == 0 {
		c.ScanTimeout = Duration(10 * time.Second)
	}
	c.ServerURL = strings.TrimRight(c.ServerURL, "/")
	for i := range c.Endpoints {
		if c.Endpoints[i].Protocol == "" {
			c.Endpoints[i].Protocol = string(tlsscan.ProtoTLS)
		}
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	var errs []error
	u, err := url.Parse(c.ServerURL)
	if c.ServerURL == "" {
		errs = append(errs, errors.New("server_url is required"))
	} else if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, fmt.Errorf("server_url must be an absolute http(s) URL, got %q", c.ServerURL))
	}
	if c.Token == "" {
		errs = append(errs, errors.New("token is required (token, token_file or VALIDTHRU_AGENT_TOKEN)"))
	} else if !strings.HasPrefix(c.Token, "vta_") {
		errs = append(errs, errors.New("token does not look like an agent token (expected vta_ prefix)"))
	}
	if time.Duration(c.Interval) < time.Minute {
		errs = append(errs, errors.New("interval must be at least 1m"))
	}
	if len(c.Paths) == 0 && len(c.Endpoints) == 0 {
		errs = append(errs, errors.New("configure at least one entry under paths or endpoints"))
	}
	for i, p := range c.Paths {
		if strings.TrimSpace(p.Path) == "" {
			errs = append(errs, fmt.Errorf("paths[%d]: path is required", i))
		}
	}
	for i, e := range c.Endpoints {
		if _, err := parseEndpoint(e); err != nil {
			errs = append(errs, fmt.Errorf("endpoints[%d]: %w", i, err))
		}
	}
	return errors.Join(errs...)
}
