package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AaronDennis07/Validthru/internal/testutil"
)

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigShorthandAndValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.yaml")
	write(t, p, []byte(`server_url: https://vt.example.com/
token: vta_abc
paths:
  - /etc/ssl/a.pem
  - path: /etc/nginx
    recursive: false
endpoints:
  - 10.0.0.1:8443
  - address: db.lan
    protocol: smtp
`))
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerURL != "https://vt.example.com" || len(c.Paths) != 2 || c.Paths[0].Path != "/etc/ssl/a.pem" || *c.Paths[1].Recursive {
		t.Errorf("paths: %+v", c)
	}
	if len(c.Endpoints) != 2 || c.Endpoints[0].Address != "10.0.0.1:8443" || c.Endpoints[1].Protocol != "smtp" {
		t.Errorf("endpoints: %+v", c.Endpoints)
	}
	tg, err := parseEndpoint(c.Endpoints[1])
	if err != nil || tg.Port != 587 {
		t.Errorf("smtp default port: %+v %v", tg, err)
	}

	write(t, p, []byte("server_url: ftp://x\ntoken: nope\ninterval: 5s\nunknown_key: 1\n"))
	if _, err := LoadConfig(p); err == nil {
		t.Error("expected error for unknown key")
	}
	write(t, p, []byte("server_url: ftp://x\ntoken: nope\ninterval: 5s\n"))
	_, err = LoadConfig(p)
	if err == nil || !strings.Contains(err.Error(), "server_url") || !strings.Contains(err.Error(), "token") ||
		!strings.Contains(err.Error(), "interval") || !strings.Contains(err.Error(), "paths or endpoints") {
		t.Errorf("expected all validation errors, got %v", err)
	}
}

func TestCollectFiles(t *testing.T) {
	dir := t.TempDir()
	ca := testutil.NewCA(t, "CA")
	leaf := ca.IssueDays(t, 30, "a.lan")
	write(t, filepath.Join(dir, "a.pem"), append(append([]byte{}, leaf.PEM...), ca.PEM...))
	write(t, filepath.Join(dir, "a.key"), leaf.KeyPEM)
	write(t, filepath.Join(dir, "bundle.crt"), append(append([]byte{}, ca.PEM...), testutil.NewCA(t, "CA2").PEM...))
	write(t, filepath.Join(dir, "nested", "b.cer"), ca.IssueDays(t, 10, "b.lan").Cert.Raw) // DER
	write(t, filepath.Join(dir, "garbage.pem"), []byte("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"))
	_ = os.Symlink(filepath.Join(dir, "a.pem"), filepath.Join(dir, "link.pem"))

	missing := filepath.Join(dir, "missing.pem")
	f := false
	cfg := &Config{Paths: []PathSource{
		{Path: dir, Exclude: []string{"bundle.crt"}},
		{Path: filepath.Join(dir, "bundle.crt"), AllCerts: true},
		{Path: filepath.Join(dir, "nested"), Recursive: &f, Include: []string{"*.cer"}},
		{Path: missing},
	}}
	c, err := NewCollector(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, oc := range c.Collect(context.Background()) {
		got[strings.TrimPrefix(oc.Location, dir)] = oc.Error
		if oc.Error == "" && len(oc.PEM) == 0 {
			t.Errorf("%s: no PEM", oc.Location)
		}
	}
	want := map[string]string{
		"/a.pem":        "",
		"/link.pem":     "",
		"/nested/b.cer": "",
		"/bundle.crt#1": "",
		"/bundle.crt#2": "",
		"/missing.pem":  "file not found",
	}
	for k, v := range want {
		e, ok := got[k]
		if !ok {
			t.Errorf("missing %s (got %v)", k, got)
			continue
		}
		if e != v {
			t.Errorf("%s: error %q, want %q", k, e, v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d entries, want %d: %v", len(got), len(want), got)
	}
}
