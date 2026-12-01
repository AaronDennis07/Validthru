package tlsscan_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/testutil"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestScanTLS(t *testing.T) {
	ca := testutil.NewCA(t, "Scan CA")
	leaf := ca.IssueDays(t, 20, "service.test", "127.0.0.1")
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.TLSCert}}
	srv.StartTLS()
	defer srv.Close()

	host, port := splitAddr(t, srv.Listener.Addr().String())
	s := &tlsscan.Scanner{Roots: ca.Pool(), Timeout: 5 * time.Second}

	res, err := s.Scan(context.Background(), tlsscan.Target{Host: host, Port: port, ServerName: "service.test"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Chain[0].Subject.CommonName != "service.test" {
		t.Errorf("got CN %q", res.Chain[0].Subject.CommonName)
	}
	if !res.Verification.ChainValid || !*res.Verification.HostnameValid {
		t.Errorf("expected valid: %+v", res.Verification)
	}
	if res.TLSVersion == "" {
		t.Error("TLS version missing")
	}

	// Hostname mismatch is reported, not returned as an error.
	res, err = s.Scan(context.Background(), tlsscan.Target{Host: host, Port: port, ServerName: "other.test"})
	if err != nil {
		t.Fatal(err)
	}
	if *res.Verification.HostnameValid {
		t.Error("expected hostname mismatch")
	}
}

func TestScanConnectionRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	host, port := splitAddr(t, l.Addr().String())
	l.Close()
	s := &tlsscan.Scanner{Timeout: 2 * time.Second}
	if _, err := s.Scan(context.Background(), tlsscan.Target{Host: host, Port: port}); err == nil {
		t.Fatal("expected error")
	}
}

// fakeSMTP speaks just enough SMTP to negotiate STARTTLS.
func TestScanSMTPStartTLS(t *testing.T) {
	ca := testutil.NewCA(t, "Mail CA")
	leaf := ca.IssueDays(t, 60, "mail.test")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		c.Write([]byte("220 mail.test ESMTP\r\n"))
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				c.Write([]byte("250-mail.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"))
			case strings.HasPrefix(line, "STARTTLS"):
				c.Write([]byte("220 Ready to start TLS\r\n"))
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf.TLSCert}})
				_ = tc.Handshake()
				tc.Close()
				return
			}
		}
	}()

	host, port := splitAddr(t, l.Addr().String())
	s := &tlsscan.Scanner{Roots: ca.Pool(), Timeout: 5 * time.Second}
	res, err := s.Scan(context.Background(), tlsscan.Target{Host: host, Port: port, ServerName: "mail.test", Protocol: tlsscan.ProtoSMTP})
	if err != nil {
		t.Fatal(err)
	}
	if res.Chain[0].Subject.CommonName != "mail.test" || !res.Verification.ChainValid {
		t.Errorf("unexpected result: %s %+v", res.Chain[0].Subject.CommonName, res.Verification)
	}
}
