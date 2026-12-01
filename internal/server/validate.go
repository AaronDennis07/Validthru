package server

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

var hostnameRe = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*\.?$`)

func validHost(h string) error {
	if h == "" {
		return errors.New("is required")
	}
	if len(h) > 253 {
		return errors.New("is too long")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	if !hostnameRe.MatchString(h) {
		return errors.New("is not a valid hostname or IP address")
	}
	return nil
}

var labelKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,62}$`)

func validLabels(l map[string]string) error {
	if len(l) > 32 {
		return errors.New("at most 32 labels")
	}
	for k, v := range l {
		if !labelKeyRe.MatchString(k) {
			return fmt.Errorf("invalid label key %q", k)
		}
		if len(v) > 200 {
			return fmt.Errorf("label %q value too long", k)
		}
	}
	return nil
}

var schemeProtocols = map[string]tlsscan.Protocol{
	"https": tlsscan.ProtoTLS, "tls": tlsscan.ProtoTLS, "ldaps": tlsscan.ProtoTLS,
	"smtps": tlsscan.ProtoTLS, "imaps": tlsscan.ProtoTLS, "pop3s": tlsscan.ProtoTLS,
	"smtp": tlsscan.ProtoSMTP, "imap": tlsscan.ProtoIMAP, "pop3": tlsscan.ProtoPOP3, "ftp": tlsscan.ProtoFTP,
}

var schemePorts = map[string]int{"https": 443, "ldaps": 636, "smtps": 465, "imaps": 993, "pop3s": 995}

// ParseTarget parses user input such as "example.com", "example.com:8443",
// "https://example.com/path", "smtp://mail.example.com" or "[::1]:443".
func ParseTarget(s string) (tlsscan.Target, error) {
	s = strings.TrimSpace(s)
	var t tlsscan.Target
	if s == "" {
		return t, errors.New("is empty")
	}
	t.Protocol = tlsscan.ProtoTLS
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return t, fmt.Errorf("invalid URL: %v", err)
		}
		scheme := strings.ToLower(u.Scheme)
		p, ok := schemeProtocols[scheme]
		if !ok {
			return t, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		t.Protocol = p
		t.Host = u.Hostname()
		if ps := u.Port(); ps != "" {
			port, err := strconv.Atoi(ps)
			if err != nil {
				return t, errors.New("invalid port")
			}
			t.Port = port
		} else if dp, ok := schemePorts[scheme]; ok {
			t.Port = dp
		} else {
			t.Port = tlsscan.DefaultPort(p)
		}
	} else if host, port, err := net.SplitHostPort(s); err == nil {
		t.Host = host
		n, err := strconv.Atoi(port)
		if err != nil {
			return t, errors.New("invalid port")
		}
		t.Port = n
	} else {
		t.Host = strings.Trim(s, "[]")
		t.Port = 443
	}
	t.Host = strings.TrimSuffix(strings.ToLower(t.Host), ".")
	if err := validHost(t.Host); err != nil {
		return t, fmt.Errorf("host %v", err)
	}
	if t.Port < 1 || t.Port > 65535 {
		return t, errors.New("port must be between 1 and 65535")
	}
	return t, nil
}
