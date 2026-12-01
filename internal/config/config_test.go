package config

import (
	"io"
	"testing"
	"time"
)

func TestLoadPrecedence(t *testing.T) {
	env := map[string]string{
		"VALIDTHRU_LISTEN":          ":9000",
		"VALIDTHRU_SCAN_TIMEOUT":    "20s",
		"VALIDTHRU_EVENT_RETENTION": "90d",
		"VALIDTHRU_BASE_URL":        "https://certs.example.com/",
	}
	c, err := Load([]string{"-listen", ":9100"}, func(k string) string { return env[k] }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9100" {
		t.Errorf("flag should override env: %s", c.Listen)
	}
	if c.ScanTimeout != 20*time.Second || c.EventRetention != 90*24*time.Hour {
		t.Errorf("durations: %v %v", c.ScanTimeout, c.EventRetention)
	}
	if c.BaseURL != "https://certs.example.com" || !c.CookiesSecure() {
		t.Errorf("base url / secure cookies: %q %v", c.BaseURL, c.CookiesSecure())
	}
	if c.DBPath != "data/validthru.db" && c.DBPath != "./data/validthru.db" {
		t.Errorf("db path default: %s", c.DBPath)
	}
}

func TestValidate(t *testing.T) {
	get := func(string) string { return "" }
	for _, args := range [][]string{
		{"-tls-cert", "x"},
		{"-base-url", "not a url"},
		{"-scan-concurrency", "0"},
		{"-log-format", "xml"},
		{"-admin-password", "short"},
	} {
		if _, err := Load(args, get, io.Discard); err == nil {
			t.Errorf("expected error for %v", args)
		}
	}
}
