package alert_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/testutil"
)

type fixture struct {
	t    *testing.T
	s    *store.Store
	eng  *alert.Engine
	now  time.Time
	hook *store.Webhook
	mon  *store.Monitor
	ca   *testutil.CA
	ctx  context.Context
}

func newFixture(t *testing.T, hook store.Webhook) *fixture {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &fixture{t: t, s: s, now: time.Now(), ca: testutil.NewCA(t, "CA"), ctx: ctx}
	f.eng = &alert.Engine{Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BaseURL: "https://vt.test",
		Now: func() time.Time { return f.now }}
	hook.Enabled = true
	if hook.Format == "" {
		hook.Format = "json"
	}
	hook.URL = "https://hooks.test"
	f.hook, err = s.CreateWebhook(ctx, &hook)
	if err != nil {
		t.Fatal(err)
	}
	f.mon, err = s.CreateMonitor(ctx, &store.Monitor{Name: "web", Host: "web.test", Port: 443, Protocol: "tls",
		IntervalSeconds: 3600, Enabled: true, Labels: map[string]string{"env": "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) observe(leaf *testutil.Leaf, errMsg string, chainValid bool) {
	f.t.Helper()
	o := store.Observation{SourceKind: store.SourceMonitor, SourceID: f.mon.ID, Location: store.MonitorLocation(f.mon),
		Labels: f.mon.Labels, Error: errMsg}
	if leaf != nil {
		info := certinfo.Extract(leaf.Cert)
		o.Info = &info
		o.ChainValid = &chainValid
		if !chainValid {
			o.ChainError = "certificate signed by unknown authority"
		}
	}
	c, ch, err := f.s.RecordObservation(f.ctx, o)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.eng.CertificateObserved(f.ctx, c, ch); err != nil {
		f.t.Fatal(err)
	}
}

// events drains and returns event types queued since the last call.
func (f *fixture) events() []alert.Event {
	f.t.Helper()
	ds, err := f.s.ClaimDueDeliveries(f.ctx, 1000, time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []alert.Event
	for _, d := range ds {
		var ev alert.Event
		if err := json.Unmarshal([]byte(d.Payload), &ev); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, ev)
		_ = f.s.CompleteDelivery(f.ctx, d.ID, store.DeliverySuccess, 200, "", nil)
	}
	return out
}

func types(evs []alert.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Type
	}
	return out
}

func expect(t *testing.T, got []alert.Event, want ...string) {
	t.Helper()
	g := types(got)
	if len(g) != len(want) {
		t.Fatalf("events = %v, want %v", g, want)
	}
	for i := range want {
		if g[i] != want[i] {
			t.Fatalf("events = %v, want %v", g, want)
		}
	}
}

var allEvents = []string{alert.EventCertExpiring, alert.EventCertExpired, alert.EventCertInvalid, alert.EventCertError,
	alert.EventCertRenewed, alert.EventCertRecovered, alert.EventAgentOffline, alert.EventAgentRecover}

func TestExpiringThresholdsFireOnce(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: allEvents, ExpiryThresholds: []int{30, 14, 7, 1}})
	leaf := f.ca.IssueDays(t, 20.5, "web.test")

	f.observe(leaf, "", true)
	evs := f.events()
	expect(t, evs, alert.EventCertExpiring)
	if evs[0].Data["threshold_days"].(float64) != 30 || *evs[0].Certificate.DaysRemaining != 20 {
		t.Errorf("unexpected data: %+v", evs[0])
	}
	if evs[0].Certificate.URL != "https://vt.test/#/certificates/1" {
		t.Errorf("url = %q", evs[0].Certificate.URL)
	}

	// Re-observing the same state does not re-notify.
	f.observe(leaf, "", true)
	expect(t, f.events())

	// Time passes: crossing 14 and then 7 days notify once each.
	f.now = f.now.Add(7 * 24 * time.Hour)
	if err := f.eng.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	expect(t, f.events(), alert.EventCertExpiring)
	f.now = f.now.Add(7 * 24 * time.Hour)
	_ = f.eng.Sweep(f.ctx)
	evs = f.events()
	expect(t, evs, alert.EventCertExpiring)
	if evs[0].Severity != alert.SeverityCritical {
		t.Errorf("6 days left should be critical, got %s", evs[0].Severity)
	}
	_ = f.eng.Sweep(f.ctx)
	expect(t, f.events())

	// Past expiry: expired event, once.
	f.now = f.now.Add(10 * 24 * time.Hour)
	_ = f.eng.Sweep(f.ctx)
	expect(t, f.events(), alert.EventCertExpired)
	_ = f.eng.Sweep(f.ctx)
	expect(t, f.events())

	// Renewal: renewed event and expiry state resets for the new cert.
	f.now = time.Now()
	f.observe(f.ca.IssueDays(t, 90, "web.test"), "", true)
	expect(t, f.events(), alert.EventCertRenewed)
}

func TestNewCertSkipsHigherThresholds(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: []string{alert.EventCertExpiring}, ExpiryThresholds: []int{30, 14, 7}})
	f.observe(f.ca.IssueDays(t, 5.5, "web.test"), "", true)
	evs := f.events()
	expect(t, evs, alert.EventCertExpiring)
	if evs[0].Data["threshold_days"].(float64) != 7 {
		t.Errorf("want the 7-day threshold only, got %v", evs[0].Data["threshold_days"])
	}
}

func TestErrorAndRecovery(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: allEvents, ExpiryThresholds: []int{7}})
	leaf := f.ca.IssueDays(t, 90, "web.test")
	f.observe(leaf, "", true)
	expect(t, f.events())

	f.observe(nil, "connection refused", true)
	expect(t, f.events(), alert.EventCertError)
	f.observe(nil, "connection refused", true)
	expect(t, f.events())

	f.observe(leaf, "", true)
	evs := f.events()
	expect(t, evs, alert.EventCertRecovered)
	if evs[0].Severity != alert.SeverityResolved {
		t.Errorf("severity = %s", evs[0].Severity)
	}
}

func TestInvalidAndRecovery(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: allEvents, ExpiryThresholds: []int{7}})
	leaf := f.ca.IssueDays(t, 90, "web.test")
	f.observe(leaf, "", false)
	expect(t, f.events(), alert.EventCertInvalid)
	f.observe(leaf, "", false)
	expect(t, f.events())
	f.observe(leaf, "", true)
	expect(t, f.events(), alert.EventCertRecovered)
}

func TestRecoveryOnlyToNotifiedWebhooks(t *testing.T) {
	// Subscribed to recoveries but not errors: must not receive a
	// "recovered" for a problem it was never told about.
	f := newFixture(t, store.Webhook{Name: "w", Events: []string{alert.EventCertRecovered}})
	leaf := f.ca.IssueDays(t, 90, "web.test")
	f.observe(nil, "boom", true)
	f.observe(leaf, "", true)
	expect(t, f.events())
}

func TestFilters(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: []string{alert.EventCertExpiring}, ExpiryThresholds: []int{30},
		FilterLabels: map[string]string{"env": "staging"}})
	f.observe(f.ca.IssueDays(t, 10, "web.test"), "", true)
	expect(t, f.events())

	g := newFixture(t, store.Webhook{Name: "w", Events: []string{alert.EventCertExpiring}, ExpiryThresholds: []int{30},
		FilterSource: store.SourceAgent})
	g.observe(g.ca.IssueDays(t, 10, "web.test"), "", true)
	expect(t, g.events())

	h := newFixture(t, store.Webhook{Name: "w", Events: []string{alert.EventCertExpiring}, ExpiryThresholds: []int{30},
		FilterMatch: "*.test, !internal.*"})
	h.observe(h.ca.IssueDays(t, 10, "web.test"), "", true)
	expect(t, h.events(), alert.EventCertExpiring)
}

func TestAgentOfflineAndRecovered(t *testing.T) {
	f := newFixture(t, store.Webhook{Name: "w", Events: allEvents})
	a, err := f.s.CreateAgent(f.ctx, "dc1", "h", "vta_", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Never connected: no alert.
	_ = f.eng.Sweep(f.ctx)
	expect(t, f.events())

	_ = f.s.TouchAgent(f.ctx, a.ID, "host1", "linux", "amd64", "v1", "10.0.0.1", 300)
	f.now = time.Now().Add(time.Hour)
	_ = f.eng.Sweep(f.ctx)
	evs := f.events()
	expect(t, evs, alert.EventAgentOffline)
	if evs[0].Agent == nil || evs[0].Agent.Name != "dc1" {
		t.Errorf("agent payload: %+v", evs[0].Agent)
	}
	_ = f.eng.Sweep(f.ctx)
	expect(t, f.events())

	f.now = time.Now()
	_ = f.s.TouchAgent(f.ctx, a.ID, "host1", "linux", "amd64", "v1", "10.0.0.1", 300)
	a, _ = f.s.GetAgent(f.ctx, a.ID)
	_ = f.eng.AgentSeen(f.ctx, a)
	expect(t, f.events(), alert.EventAgentRecover)
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"web?.test", "web1.test", true},
		{"web?.test", "web12.test", false},
		{"*", "", true},
		{"/etc/ssl/*", "/etc/ssl/a/b.pem", true},
		{"abc", "abcd", false},
	}
	for _, c := range cases {
		if got := alert.Glob(c.p, c.s); got != c.want {
			t.Errorf("Glob(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}
