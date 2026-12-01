package server

import (
	"testing"

	"github.com/AaronDennis07/Validthru/internal/tlsscan"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in    string
		host  string
		port  int
		proto tlsscan.Protocol
		err   bool
	}{
		{"example.com", "example.com", 443, tlsscan.ProtoTLS, false},
		{"Example.COM.", "example.com", 443, tlsscan.ProtoTLS, false},
		{"example.com:8443", "example.com", 8443, tlsscan.ProtoTLS, false},
		{"https://example.com/path?q=1", "example.com", 443, tlsscan.ProtoTLS, false},
		{"https://example.com:9443", "example.com", 9443, tlsscan.ProtoTLS, false},
		{"smtp://mail.example.com", "mail.example.com", 587, tlsscan.ProtoSMTP, false},
		{"imaps://mail.example.com", "mail.example.com", 993, tlsscan.ProtoTLS, false},
		{"ldaps://dc.corp", "dc.corp", 636, tlsscan.ProtoTLS, false},
		{"[2001:db8::1]:443", "2001:db8::1", 443, tlsscan.ProtoTLS, false},
		{"10.0.0.1", "10.0.0.1", 443, tlsscan.ProtoTLS, false},
		{"gopher://x.com", "", 0, "", true},
		{"bad host", "", 0, "", true},
		{"example.com:0", "", 0, "", true},
		{"", "", 0, "", true},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.in)
		if c.err {
			if err == nil {
				t.Errorf("ParseTarget(%q) expected error, got %+v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.in, err)
			continue
		}
		if got.Host != c.host || got.Port != c.port || got.Protocol != c.proto {
			t.Errorf("ParseTarget(%q) = %+v, want %s:%d %s", c.in, got, c.host, c.port, c.proto)
		}
	}
}

func TestValidLabels(t *testing.T) {
	if validLabels(map[string]string{"env": "prod", "app.kubernetes.io/name": "x"}) != nil {
		t.Error("valid labels rejected")
	}
	if validLabels(map[string]string{"bad key": "x"}) == nil {
		t.Error("invalid key accepted")
	}
}
