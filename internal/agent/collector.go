package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AaronDennis07/Validthru/internal/api"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

const (
	maxFileSize       = 4 << 20 // 4 MiB; certificate files are tiny
	maxFilesPerSource = 5000
	endpointWorkers   = 8
)

var defaultIncludes = []string{"*.pem", "*.crt", "*.cer", "*.cert", "*.der"}

// Collector discovers certificates according to a Config.
type Collector struct {
	Cfg     *Config
	Log     *slog.Logger
	roots   *x509.CertPool
	scanner *tlsscan.Scanner
}

// NewCollector prepares trust pools for verification.
func NewCollector(cfg *Config, log *slog.Logger) (*Collector, error) {
	useSystem := cfg.Trust.SystemRoots == nil || *cfg.Trust.SystemRoots
	var bundles [][]byte
	for _, f := range cfg.Trust.CAFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read trust CA %s: %w", f, err)
		}
		bundles = append(bundles, b)
	}
	pool, err := certinfo.LoadPool(useSystem, bundles...)
	if err != nil {
		return nil, err
	}
	return &Collector{
		Cfg: cfg, Log: log, roots: pool,
		scanner: &tlsscan.Scanner{Roots: pool, Timeout: time.Duration(cfg.ScanTimeout)},
	}, nil
}

// Collect gathers all configured certificates.
func (c *Collector) Collect(ctx context.Context) []api.ObservedCert {
	var out []api.ObservedCert
	seen := map[string]bool{}
	for _, src := range c.Cfg.Paths {
		for _, oc := range c.collectPath(src) {
			if !seen[oc.Location] {
				seen[oc.Location] = true
				out = append(out, oc)
			}
		}
	}
	for _, oc := range c.collectEndpoints(ctx) {
		if !seen[oc.Location] {
			seen[oc.Location] = true
			out = append(out, oc)
		}
	}
	return out
}

func (c *Collector) collectPath(src PathSource) []api.ObservedCert {
	path := expandHome(src.Path)
	explicit := !hasGlob(path)

	var files []string
	if hasGlob(path) {
		matches, err := filepath.Glob(path)
		if err != nil {
			return []api.ObservedCert{errorCert(src.Path, src.Labels, fmt.Sprintf("invalid glob: %v", err))}
		}
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && fi.Mode().IsRegular() {
				files = append(files, m)
			}
		}
	} else {
		fi, err := os.Stat(path)
		if err != nil {
			return []api.ObservedCert{errorCert(path, src.Labels, describeFSError(err))}
		}
		if fi.IsDir() {
			explicit = false
			files = c.walkDir(path, src)
		} else {
			files = []string{path}
		}
	}

	sort.Strings(files)
	if len(files) > maxFilesPerSource {
		c.Log.Warn("too many files; truncating", "path", src.Path, "found", len(files), "limit", maxFilesPerSource)
		files = files[:maxFilesPerSource]
	}

	var out []api.ObservedCert
	for _, f := range files {
		abs, err := filepath.Abs(f)
		if err == nil {
			f = abs
		}
		out = append(out, c.readFile(f, src, explicit)...)
	}
	return out
}

func (c *Collector) walkDir(root string, src PathSource) []string {
	recursive := src.Recursive == nil || *src.Recursive
	includes := src.Include
	if len(includes) == 0 {
		includes = defaultIncludes
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			c.Log.Debug("walk error", "path", p, "err", err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && !recursive {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if matchAny(src.Exclude, name) || !matchAny(includes, name) {
			return nil
		}
		// Follow symlinks to files (e.g. /etc/letsencrypt/live) but never
		// into directories, which could loop.
		if d.Type()&fs.ModeSymlink != 0 {
			fi, err := os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		files = append(files, p)
		if len(files) > maxFilesPerSource {
			return fs.SkipAll
		}
		return nil
	})
	return files
}

func (c *Collector) readFile(path string, src PathSource, explicit bool) []api.ObservedCert {
	data, err := readLimited(path, maxFileSize)
	if err != nil {
		if explicit {
			return []api.ObservedCert{errorCert(path, src.Labels, describeFSError(err))}
		}
		c.Log.Debug("skip unreadable file", "path", path, "err", err)
		return nil
	}
	certs, err := certinfo.ParseChain(data)
	if err != nil {
		// Files discovered by directory walk or glob that hold no
		// certificate (e.g. private keys) are silently ignored.
		if explicit {
			return []api.ObservedCert{errorCert(path, src.Labels, err.Error())}
		}
		if !errors.Is(err, certinfo.ErrNoCertificates) {
			c.Log.Debug("skip unparsable file", "path", path, "err", err)
		}
		return nil
	}

	if !src.AllCerts {
		return []api.ObservedCert{c.fileCert(path, certs, src)}
	}
	out := make([]api.ObservedCert, 0, len(certs))
	for i, cert := range certs {
		loc := path
		if len(certs) > 1 {
			loc = path + "#" + strconv.Itoa(i+1)
		}
		out = append(out, c.fileCert(loc, []*x509.Certificate{cert}, src))
	}
	return out
}

func (c *Collector) fileCert(loc string, chain []*x509.Certificate, src PathSource) api.ObservedCert {
	oc := api.ObservedCert{
		Kind: api.KindFile, Location: loc, PEM: certinfo.EncodePEM(chain), Labels: src.Labels,
	}
	if src.Verify && !chain[0].IsCA {
		v := certinfo.Verify(chain, c.roots, "", time.Now())
		oc.ChainValid = &v.ChainValid
		oc.ChainError = v.ChainError
	}
	return oc
}

func (c *Collector) collectEndpoints(ctx context.Context) []api.ObservedCert {
	eps := c.Cfg.Endpoints
	out := make([]api.ObservedCert, len(eps))
	sem := make(chan struct{}, endpointWorkers)
	var wg sync.WaitGroup
	for i, ep := range eps {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ep EndpointSource) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = c.scanEndpoint(ctx, ep)
		}(i, ep)
	}
	wg.Wait()
	return out
}

func (c *Collector) scanEndpoint(ctx context.Context, ep EndpointSource) api.ObservedCert {
	t, err := parseEndpoint(ep)
	loc := endpointLocation(ep)
	if err != nil {
		return errorCert(loc, ep.Labels, err.Error())
	}
	res, err := c.scanner.Scan(ctx, t)
	if err != nil {
		// One retry for transient failures.
		select {
		case <-time.After(2 * time.Second):
			res, err = c.scanner.Scan(ctx, t)
		case <-ctx.Done():
		}
	}
	if err != nil {
		return api.ObservedCert{Kind: api.KindEndpoint, Location: loc, Error: err.Error(), Labels: ep.Labels}
	}
	v := res.Verification
	return api.ObservedCert{
		Kind: api.KindEndpoint, Location: loc, PEM: certinfo.EncodePEM(res.Chain), Labels: ep.Labels,
		ChainValid: &v.ChainValid, ChainError: v.ChainError, HostnameValid: v.HostnameValid,
		HostnameError: v.HostnameError, TLSVersion: res.TLSVersion,
	}
}

func parseEndpoint(ep EndpointSource) (tlsscan.Target, error) {
	var t tlsscan.Target
	addr := strings.TrimSpace(ep.Address)
	if addr == "" {
		return t, errors.New("address is required")
	}
	proto := ep.Protocol
	if proto == "" {
		proto = string(tlsscan.ProtoTLS)
	}
	if !tlsscan.ValidProtocol(proto) {
		return t, fmt.Errorf("unsupported protocol %q", proto)
	}
	host, portS, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		portS = strconv.Itoa(tlsscan.DefaultPort(tlsscan.Protocol(proto)))
	}
	port, err := strconv.Atoi(portS)
	if err != nil || port < 1 || port > 65535 {
		return t, fmt.Errorf("invalid port in %q", addr)
	}
	if host == "" {
		return t, fmt.Errorf("missing host in %q", addr)
	}
	return tlsscan.Target{Host: host, Port: port, ServerName: ep.ServerName, Protocol: tlsscan.Protocol(proto)}, nil
}

func endpointLocation(ep EndpointSource) string {
	loc := strings.TrimSpace(ep.Address)
	if t, err := parseEndpoint(ep); err == nil {
		loc = t.Address()
	}
	if ep.ServerName != "" {
		loc += " (" + ep.ServerName + ")"
	}
	if ep.Protocol != "" && ep.Protocol != string(tlsscan.ProtoTLS) {
		loc = ep.Protocol + "://" + loc
	}
	return loc
}

func errorCert(loc string, labels map[string]string, msg string) api.ObservedCert {
	return api.ObservedCert{Kind: api.KindFile, Location: loc, Error: msg, Labels: labels}
}

func describeFSError(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied (does the agent user have read access?)"
	}
	return err.Error()
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file larger than %d bytes", limit)
	}
	return data, nil
}

func hasGlob(p string) bool { return strings.ContainsAny(p, "*?[") }

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
