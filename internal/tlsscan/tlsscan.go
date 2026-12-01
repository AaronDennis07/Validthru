// Package tlsscan connects to TLS endpoints and retrieves the presented
// certificate chain. It supports implicit TLS and STARTTLS for common
// plaintext protocols.
package tlsscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/certinfo"
)

// Protocol selects how the TLS session is established.
type Protocol string

const (
	ProtoTLS  Protocol = "tls"
	ProtoSMTP Protocol = "smtp"
	ProtoIMAP Protocol = "imap"
	ProtoPOP3 Protocol = "pop3"
	ProtoFTP  Protocol = "ftp"
)

// ValidProtocol reports whether p is supported.
func ValidProtocol(p string) bool {
	switch Protocol(p) {
	case ProtoTLS, ProtoSMTP, ProtoIMAP, ProtoPOP3, ProtoFTP:
		return true
	}
	return false
}

// Target describes an endpoint to scan.
type Target struct {
	Host       string
	Port       int
	ServerName string // SNI and hostname to verify; defaults to Host
	Protocol   Protocol
}

// Address returns host:port.
func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

func (t Target) sni() string {
	if t.ServerName != "" {
		return t.ServerName
	}
	return t.Host
}

// Result is the outcome of a successful handshake.
type Result struct {
	Chain        []*x509.Certificate
	Verification certinfo.Verification
	TLSVersion   string
	CipherSuite  string
	ResolvedIP   string
	Duration     time.Duration
}

// Scanner performs scans. It is safe for concurrent use.
type Scanner struct {
	Roots   *x509.CertPool // nil = system roots
	Timeout time.Duration
	Dialer  *net.Dialer
}

// Scan connects to the target and returns its certificate chain. Chain
// verification problems are reported in Result.Verification rather than as
// errors; only connection and handshake failures return an error.
func (s *Scanner) Scan(ctx context.Context, t Target) (*Result, error) {
	if t.Protocol == "" {
		t.Protocol = ProtoTLS
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := s.Dialer
	if d == nil {
		d = &net.Dialer{}
	}

	start := time.Now()
	raw, err := d.DialContext(ctx, "tcp", t.Address())
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}

	if err := startTLS(raw, t.Protocol); err != nil {
		return nil, fmt.Errorf("starttls (%s): %w", t.Protocol, err)
	}

	sni := t.sni()
	cfg := &tls.Config{
		// Verification is done manually below so that chain trust and
		// hostname problems can be reported separately instead of
		// aborting the handshake.
		InsecureSkipVerify: true, //nolint:gosec // verified explicitly via certinfo.Verify
		MinVersion:         tls.VersionTLS10,
	}
	if net.ParseIP(sni) == nil {
		cfg.ServerName = sni
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()

	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("server presented no certificates")
	}

	res := &Result{
		Chain:        state.PeerCertificates,
		Verification: certinfo.Verify(state.PeerCertificates, s.Roots, sni, time.Now()),
		TLSVersion:   tls.VersionName(state.Version),
		CipherSuite:  tls.CipherSuiteName(state.CipherSuite),
		Duration:     time.Since(start),
	}
	if addr, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
		res.ResolvedIP = addr.IP.String()
	}
	return res, nil
}

func startTLS(c net.Conn, p Protocol) error {
	r := bufio.NewReader(c)
	switch p {
	case ProtoTLS:
		return nil
	case ProtoSMTP:
		if _, err := readSMTP(r, "220"); err != nil {
			return err
		}
		if err := writeLine(c, "EHLO validthru.local"); err != nil {
			return err
		}
		if _, err := readSMTP(r, "250"); err != nil {
			return err
		}
		if err := writeLine(c, "STARTTLS"); err != nil {
			return err
		}
		_, err := readSMTP(r, "220")
		return err
	case ProtoIMAP:
		if err := expectPrefix(r, "* OK"); err != nil {
			return err
		}
		if err := writeLine(c, "a1 STARTTLS"); err != nil {
			return err
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if !strings.HasPrefix(line, "a1 OK") {
					return fmt.Errorf("unexpected response %q", strings.TrimSpace(line))
				}
				return nil
			}
		}
	case ProtoPOP3:
		if err := expectPrefix(r, "+OK"); err != nil {
			return err
		}
		if err := writeLine(c, "STLS"); err != nil {
			return err
		}
		return expectPrefix(r, "+OK")
	case ProtoFTP:
		if _, err := readSMTP(r, "220"); err != nil {
			return err
		}
		if err := writeLine(c, "AUTH TLS"); err != nil {
			return err
		}
		_, err := readSMTP(r, "234")
		return err
	}
	return fmt.Errorf("unsupported protocol %q", p)
}

func writeLine(c net.Conn, s string) error {
	_, err := c.Write([]byte(s + "\r\n"))
	return err
}

func expectPrefix(r *bufio.Reader, prefix string) error {
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, prefix) {
		return fmt.Errorf("unexpected response %q", strings.TrimSpace(line))
	}
	return nil
}

// readSMTP reads a (possibly multi-line) SMTP/FTP style reply and checks
// its code.
func readSMTP(r *bufio.Reader, code string) (string, error) {
	var last string
	for i := 0; i < 100; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		last = strings.TrimRight(line, "\r\n")
		if len(last) < 4 {
			return "", fmt.Errorf("short response %q", last)
		}
		if last[3] == ' ' {
			if !strings.HasPrefix(last, code) {
				return "", fmt.Errorf("unexpected response %q", last)
			}
			return last, nil
		}
	}
	return "", fmt.Errorf("response too long (last line %q)", last)
}

// DefaultPort returns the conventional port for a protocol.
func DefaultPort(p Protocol) int {
	switch p {
	case ProtoSMTP:
		return 587
	case ProtoIMAP:
		return 143
	case ProtoPOP3:
		return 110
	case ProtoFTP:
		return 21
	default:
		return 443
	}
}
