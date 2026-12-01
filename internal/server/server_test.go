package server_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/agent"
	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/config"
	"github.com/AaronDennis07/Validthru/internal/monitor"
	"github.com/AaronDennis07/Validthru/internal/server"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/testutil"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
	"github.com/AaronDennis07/Validthru/internal/webhook"
	"github.com/AaronDennis07/Validthru/web"
)

type env struct {
	t      *testing.T
	url    string
	client *http.Client
	store  *store.Store
	ca     *testutil.CA
	disp   *webhook.Dispatcher
	ctx    context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg, err := config.Load([]string{"-db", filepath.Join(t.TempDir(), "t.db"), "-min-monitor-interval", "10s"},
		func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := testutil.NewCA(t, "Env CA")
	disp := webhook.NewDispatcher(st, log, 2, false)
	eng := &alert.Engine{Store: st, Log: log, Notify: disp.Wake}
	sch := &monitor.Scheduler{Store: st, Engine: eng, Log: log, RetryDelay: 10 * time.Millisecond,
		Scanner: &tlsscan.Scanner{Roots: ca.Pool(), Timeout: 3 * time.Second}}
	srv := server.New(cfg, st, eng, sch, disp, log, web.Assets())
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	go disp.Run(ctx)

	jar, _ := cookiejar.New(nil)
	return &env{t: t, url: ts.URL, client: &http.Client{Jar: jar}, store: st, ca: ca, disp: disp, ctx: ctx}
}

func (e *env) do(method, path string, body any, out any) int {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, r)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "validthru")
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		data, _ := io.ReadAll(resp.Body)
		if err := json.Unmarshal(data, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, data, err)
		}
	}
	return resp.StatusCode
}

func (e *env) login() {
	e.t.Helper()
	if code := e.do("POST", "/api/v1/auth/setup", map[string]string{"username": "admin", "password": "correct horse"}, nil); code != 201 {
		e.t.Fatalf("setup: %d", code)
	}
}

func tlsServer(t *testing.T, leaf *testutil.Leaf) (string, int) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.TLSCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	return h, port
}

func TestAuthFlow(t *testing.T) {
	e := newEnv(t)
	var st map[string]any
	e.do("GET", "/api/v1/auth/status", nil, &st)
	if st["setup_required"] != true {
		t.Fatal("setup should be required")
	}
	if code := e.do("GET", "/api/v1/overview", nil, nil); code != 401 {
		t.Fatalf("unauthenticated overview: %d", code)
	}
	if code := e.do("POST", "/api/v1/auth/setup", map[string]string{"username": "admin", "password": "short"}, nil); code != 422 {
		t.Fatalf("weak password accepted: %d", code)
	}
	e.login()
	if code := e.do("POST", "/api/v1/auth/setup", map[string]string{"username": "evil", "password": "password123"}, nil); code != 409 {
		t.Fatalf("second setup: %d", code)
	}
	if code := e.do("GET", "/api/v1/overview", nil, nil); code != 200 {
		t.Fatalf("overview after setup: %d", code)
	}

	// CSRF: cookie-authenticated mutation without the custom header.
	req, _ := http.NewRequest("POST", e.url+"/api/v1/monitors", strings.NewReader(`{"target":"example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, _ := e.client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("CSRF protection: got %d", resp.StatusCode)
	}

	// Logout, then a wrong password, then the right one.
	e.do("POST", "/api/v1/auth/logout", nil, nil)
	if code := e.do("GET", "/api/v1/overview", nil, nil); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
	if code := e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "wrong password"}, nil); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code := e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "correct horse"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}
}

func TestAPIToken(t *testing.T) {
	e := newEnv(t)
	e.login()
	var res struct {
		Token string `json:"token"`
	}
	if code := e.do("POST", "/api/v1/tokens", map[string]string{"name": "automation"}, &res); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	plain := &http.Client{}
	req, _ := http.NewRequest("GET", e.url+"/api/v1/certificates", nil)
	resp, _ := plain.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("API without token: %d", resp.StatusCode)
	}
	req.Header.Set("Authorization", "Bearer "+res.Token)
	resp, _ = plain.Do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("API with token: %d %s", resp.StatusCode, body)
	}
	// API tokens can mutate without the CSRF header (no cookie).
	req, _ = http.NewRequest("POST", e.url+"/api/v1/monitors", strings.NewReader(`{"target":"api.example.com"}`))
	req.Header.Set("Authorization", "Bearer "+res.Token)
	resp, _ = plain.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("token-authenticated create: %d", resp.StatusCode)
	}
}

func TestMonitorScanAndWebhook(t *testing.T) {
	e := newEnv(t)
	e.login()

	// Webhook receiver.
	var mu sync.Mutex
	var received []alert.Event
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev alert.Event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
	}))
	defer hookSrv.Close()

	var hook store.Webhook
	code := e.do("POST", "/api/v1/webhooks", map[string]any{
		"name": "test", "url": hookSrv.URL, "format": "json",
		"events": []string{"certificate.expiring", "certificate.invalid"}, "expiry_thresholds": []int{30, 7},
	}, &hook)
	if code != 201 || !strings.HasPrefix(hook.Secret, "whsec_") {
		t.Fatalf("create webhook: %d %+v", code, hook)
	}

	// The list endpoint must not leak the secret.
	var hooks []store.Webhook
	e.do("GET", "/api/v1/webhooks", nil, &hooks)
	if len(hooks) != 1 || strings.HasPrefix(hooks[0].Secret, "whsec_") {
		t.Fatalf("secret leaked in list: %+v", hooks)
	}

	leaf := e.ca.IssueDays(t, 10.5, "shop.test")
	host, port := tlsServer(t, leaf)
	var m store.Monitor
	code = e.do("POST", "/api/v1/monitors", map[string]any{
		"host": host, "port": port, "server_name": "shop.test", "interval_seconds": 3600,
		"labels": map[string]string{"env": "prod"},
	}, &m)
	if code != 201 {
		t.Fatalf("create monitor: %d", code)
	}

	var c struct {
		store.Certificate
		Status        string `json:"status"`
		DaysRemaining int    `json:"days_remaining"`
	}
	if code := e.do("POST", "/api/v1/monitors/"+strconv.FormatInt(m.ID, 10)+"/scan", nil, &c); code != 200 {
		t.Fatalf("scan: %d", code)
	}
	if c.SubjectCN != "shop.test" || c.Status != "warning" || c.DaysRemaining != 10 || c.LastError != "" {
		t.Fatalf("unexpected scan result: %+v", c)
	}
	if c.ChainValid == nil || !*c.ChainValid || c.HostnameValid == nil || !*c.HostnameValid {
		t.Fatalf("verification: %+v", c)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("webhook not delivered")
		}
		e.disp.Wake()
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	ev := received[0]
	mu.Unlock()
	if ev.Type != "certificate.expiring" || ev.Certificate.Labels["env"] != "prod" || ev.Data["threshold_days"].(float64) != 30 {
		t.Fatalf("unexpected event: %+v", ev)
	}

	// Certificate list filtering.
	var list struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	e.do("GET", "/api/v1/certificates?status=warning&q=shop", nil, &list)
	if list.Total != 1 {
		t.Fatalf("filtered list: %+v", list)
	}
	e.do("GET", "/api/v1/certificates?status=ok", nil, &list)
	if list.Total != 0 {
		t.Fatalf("status filter: %+v", list)
	}

	// Test-send endpoint.
	var tr struct {
		OK bool `json:"ok"`
	}
	e.do("POST", "/api/v1/webhooks/"+strconv.FormatInt(hook.ID, 10)+"/test", nil, &tr)
	if !tr.OK {
		t.Fatal("test send failed")
	}
}

func TestMonitorValidation(t *testing.T) {
	e := newEnv(t)
	e.login()
	var errResp struct {
		Fields map[string]string `json:"fields"`
	}
	code := e.do("POST", "/api/v1/monitors", map[string]any{"host": "bad host!", "port": 70000, "interval_seconds": 1}, &errResp)
	if code != 422 || errResp.Fields["host"] == "" || errResp.Fields["port"] == "" || errResp.Fields["interval_seconds"] == "" {
		t.Fatalf("validation: %d %+v", code, errResp)
	}
	var bulk struct {
		Created int `json:"created"`
	}
	e.do("POST", "/api/v1/monitors/bulk", map[string]any{"targets": []string{"a.example.com", "https://b.example.com:8443/x", "# comment", "a.example.com", "not valid!"}}, &bulk)
	if bulk.Created != 2 {
		t.Fatalf("bulk created %d, want 2", bulk.Created)
	}
}

func TestAgentEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.login()

	var created struct {
		Agent store.Agent `json:"agent"`
		Token string      `json:"token"`
	}
	if code := e.do("POST", "/api/v1/agents", map[string]any{"name": "dc1-web", "labels": map[string]string{"site": "dc1"}}, &created); code != 201 {
		t.Fatalf("create agent: %d", code)
	}

	// Certificate files on "the host".
	dir := t.TempDir()
	privCA := testutil.NewCA(t, "Private CA")
	leaf := privCA.IssueDays(t, 5.5, "internal.lan")
	writeFile(t, filepath.Join(dir, "app.pem"), append(leaf.PEM, privCA.PEM...))
	writeFile(t, filepath.Join(dir, "app.key"), leaf.KeyPEM)
	writeFile(t, filepath.Join(dir, "sub", "other.crt"), privCA.IssueDays(t, 200, "other.lan").PEM)
	writeFile(t, filepath.Join(dir, "sub", "key-only.pem"), leaf.KeyPEM)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, caFile, privCA.PEM)

	// An internal endpoint reachable only by the agent.
	epLeaf := privCA.IssueDays(t, 60, "svc.lan")
	host, port := tlsServer(t, epLeaf)

	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	writeFile(t, cfgPath, []byte(`server_url: `+e.url+`
token: `+created.Token+`
interval: 1h
labels: {site: overridden, team: infra}
trust:
  ca_files: [`+caFile+`]
paths:
  - path: `+dir+`
    verify: true
endpoints:
  - address: `+net.JoinHostPort(host, strconv.Itoa(port))+`
    server_name: svc.lan
`))
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	var list struct {
		Items []struct {
			store.Certificate
			Status string `json:"status"`
		} `json:"items"`
	}
	e.do("GET", "/api/v1/certificates?source=agent", nil, &list)
	if len(list.Items) != 3 {
		t.Fatalf("want 3 agent certificates (2 files + 1 endpoint), got %d: %+v", len(list.Items), list.Items)
	}
	byName := map[string]int{}
	for i, c := range list.Items {
		byName[c.SubjectCN] = i
	}
	app := list.Items[byName["internal.lan"]]
	if app.Status != "critical" || app.ChainValid == nil || !*app.ChainValid || app.SourceName != "dc1-web" {
		t.Errorf("app cert: %+v", app)
	}
	if app.Labels["site"] != "dc1" || app.Labels["team"] != "infra" {
		t.Errorf("server labels must win over agent labels: %v", app.Labels)
	}
	svc := list.Items[byName["svc.lan"]]
	if svc.LocationKind != "endpoint" || svc.HostnameValid == nil || !*svc.HostnameValid {
		t.Errorf("endpoint cert: %+v", svc)
	}

	var agents []struct {
		store.Agent
		Online bool `json:"online"`
		Count  int  `json:"certificate_count"`
	}
	e.do("GET", "/api/v1/agents", nil, &agents)
	if len(agents) != 1 || !agents[0].Online || agents[0].Count != 3 || agents[0].Hostname == "" {
		t.Fatalf("agent state: %+v", agents)
	}

	// Removing a file removes the certificate on the next report.
	os.Remove(filepath.Join(dir, "sub", "other.crt"))
	if err := ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.do("GET", "/api/v1/certificates?source=agent", nil, &list)
	if len(list.Items) != 2 {
		t.Fatalf("stale certificate not removed: %d", len(list.Items))
	}

	// A rotated token stops the old one working.
	e.do("POST", "/api/v1/agents/"+strconv.FormatInt(created.Agent.ID, 10)+"/rotate-token", nil, nil)
	if err := ag.RunOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("old token should be rejected, got %v", err)
	}
}

func TestDashboardServed(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "assets/app.js?v=") {
		t.Fatalf("index: %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Error("CSP header missing")
	}
	resp, _ = http.Get(e.url + "/assets/app.js?v=x")
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %s", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	resp, _ = http.Get(e.url + "/api/v1/nope")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown api: %d", resp.StatusCode)
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
