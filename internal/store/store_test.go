package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/testutil"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrationsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	for i := 0; i < 2; i++ {
		s, err := store.Open(context.Background(), path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		s.Close()
	}
}

func TestFirstUserOnlyOnce(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if _, err := s.CreateFirstUser(ctx, "admin", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFirstUser(ctx, "admin2", "x"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	if _, err := s.UserByUsername(ctx, "ADMIN"); err != nil {
		t.Errorf("username lookup should be case-insensitive: %v", err)
	}
	u, _ := s.UserByUsername(ctx, "admin")
	if err := s.DeleteUser(ctx, u.ID); !errors.Is(err, store.ErrLastUser) {
		t.Errorf("deleting last user: want ErrLastUser, got %v", err)
	}
}

func TestRecordObservationLifecycle(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	ca := testutil.NewCA(t, "CA")

	m, err := s.CreateMonitor(ctx, &store.Monitor{Name: "x", Host: "x.test", Port: 443, Protocol: "tls", IntervalSeconds: 3600, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	obs := func(info *certinfo.Info, errMsg string) store.Observation {
		valid := true
		return store.Observation{SourceKind: store.SourceMonitor, SourceID: m.ID, Location: store.MonitorLocation(m),
			Info: info, ChainValid: &valid, Error: errMsg}
	}

	// First failure creates an error row.
	c, ch, err := s.RecordObservation(ctx, obs(nil, "connection refused"))
	if err != nil {
		t.Fatal(err)
	}
	if !ch.New || !ch.ErrorStarted || c.HasCert() || c.Status(store.DefaultSettings, time.Now()) != store.StatusError {
		t.Fatalf("unexpected first error state: %+v %+v", ch, c)
	}

	// Success recovers and records the cert.
	info1 := certinfo.Extract(ca.IssueDays(t, 100, "x.test").Cert)
	c, ch, err = s.RecordObservation(ctx, obs(&info1, ""))
	if err != nil {
		t.Fatal(err)
	}
	if ch.New || !ch.ErrorCleared || ch.Renewed || c.Fingerprint != info1.Fingerprint || c.LastError != "" {
		t.Fatalf("unexpected recovery state: %+v", ch)
	}
	if c.Status(store.DefaultSettings, time.Now()) != store.StatusOK {
		t.Errorf("want ok, got %s", c.Status(store.DefaultSettings, time.Now()))
	}

	// Failure keeps the last known certificate.
	c, ch, _ = s.RecordObservation(ctx, obs(nil, "timeout"))
	if !ch.ErrorStarted || c.Fingerprint != info1.Fingerprint || c.LastError != "timeout" {
		t.Fatalf("error should keep last cert: %+v", c)
	}

	// New fingerprint is a renewal.
	info2 := certinfo.Extract(ca.IssueDays(t, 200, "x.test").Cert)
	c, ch, _ = s.RecordObservation(ctx, obs(&info2, ""))
	if !ch.Renewed || ch.PrevFingerprint != info1.Fingerprint || c.Fingerprint != info2.Fingerprint {
		t.Fatalf("expected renewal: %+v", ch)
	}

	events, err := s.ListCertificateEvents(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for i := len(events) - 1; i >= 0; i-- {
		types = append(types, events[i].Type)
	}
	want := []string{"error", "discovered", "recovered", "error", "renewed", "recovered"}
	if len(types) != len(want) {
		t.Fatalf("events = %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("events = %v, want %v", types, want)
		}
	}
}

func TestStatusPriority(t *testing.T) {
	now := time.Now()
	st := store.DefaultSettings
	f, tr := false, true
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	cases := []struct {
		name string
		c    store.Certificate
		want string
	}{
		{"ok", store.Certificate{Fingerprint: "a", NotAfter: at(100 * 24 * time.Hour), ChainValid: &tr}, store.StatusOK},
		{"warning", store.Certificate{Fingerprint: "a", NotAfter: at(20 * 24 * time.Hour)}, store.StatusWarning},
		{"critical", store.Certificate{Fingerprint: "a", NotAfter: at(3 * 24 * time.Hour)}, store.StatusCritical},
		{"expired beats invalid", store.Certificate{Fingerprint: "a", NotAfter: at(-time.Hour), ChainValid: &f}, store.StatusExpired},
		{"invalid", store.Certificate{Fingerprint: "a", NotAfter: at(100 * 24 * time.Hour), HostnameValid: &f}, store.StatusInvalid},
		{"error", store.Certificate{Fingerprint: "a", NotAfter: at(100 * 24 * time.Hour), LastError: "x"}, store.StatusError},
		{"never seen", store.Certificate{LastError: "x"}, store.StatusError},
	}
	for _, c := range cases {
		if got := c.c.Status(st, now); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestAlertStateDedup(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	w, err := s.CreateWebhook(ctx, &store.Webhook{Name: "w", URL: "https://example.test", Format: "json", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ok, _ := s.MarkFired(ctx, w.ID, "cert:1", "expiring:abc:30")
	dup, _ := s.MarkFired(ctx, w.ID, "cert:1", "expiring:abc:30")
	if !ok || dup {
		t.Fatalf("MarkFired dedup broken: first=%v second=%v", ok, dup)
	}
	_, _ = s.MarkFired(ctx, w.ID, "cert:1", "invalid:abc")
	ids, err := s.ClearFired(ctx, "cert:1", "invalid:")
	if err != nil || len(ids) != 1 || ids[0] != w.ID {
		t.Fatalf("ClearFired = %v, %v", ids, err)
	}
	// Expiring state untouched by clearing "invalid:".
	if again, _ := s.MarkFired(ctx, w.ID, "cert:1", "expiring:abc:30"); again {
		t.Error("expiring state should persist")
	}
}

func TestClaimDueMonitorsLeases(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for _, h := range []string{"a.test", "b.test"} {
		if _, err := s.CreateMonitor(ctx, &store.Monitor{Name: h, Host: h, Port: 443, Protocol: "tls", IntervalSeconds: 60, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.ClaimDueMonitors(ctx, 10, time.Minute)
	if err != nil || len(first) != 2 {
		t.Fatalf("claim: %v %d", err, len(first))
	}
	second, _ := s.ClaimDueMonitors(ctx, 10, time.Minute)
	if len(second) != 0 {
		t.Fatalf("leased monitors claimed twice: %d", len(second))
	}
	if _, err := s.CreateMonitor(ctx, &store.Monitor{Name: "a", Host: "a.test", Port: 443, Protocol: "tls", IntervalSeconds: 60}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate endpoint: want ErrConflict, got %v", err)
	}
}

func TestRemoveAgentCertificatesExcept(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	a, err := s.CreateAgent(ctx, "agent", "hash", "vta_x", nil)
	if err != nil {
		t.Fatal(err)
	}
	ca := testutil.NewCA(t, "CA")
	for _, loc := range []string{"/a.pem", "/b.pem"} {
		info := certinfo.Extract(ca.IssueDays(t, 10, "x.test").Cert)
		if _, _, err := s.RecordObservation(ctx, store.Observation{SourceKind: store.SourceAgent, SourceID: a.ID, Location: loc, LocationKind: "file", Info: &info}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.RemoveAgentCertificatesExcept(ctx, a.ID, map[string]bool{"/a.pem": true})
	if err != nil || n != 1 {
		t.Fatalf("removed %d, %v", n, err)
	}
	certs, _ := s.ListCertificates(ctx, store.CertFilter{SourceKind: store.SourceAgent})
	if len(certs) != 1 || certs[0].Location != "/a.pem" || certs[0].SourceName != "agent" {
		t.Fatalf("unexpected remaining: %+v", certs)
	}
}

func TestDeliveryRetryFlow(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	w, _ := s.CreateWebhook(ctx, &store.Webhook{Name: "w", URL: "https://example.test", Format: "json", Enabled: true})
	id, err := s.EnqueueDelivery(ctx, w.ID, "evt_1", "test", "{}")
	if err != nil {
		t.Fatal(err)
	}
	batch, _ := s.ClaimDueDeliveries(ctx, 10, time.Minute)
	if len(batch) != 1 || batch[0].WebhookName != "w" {
		t.Fatalf("claim: %+v", batch)
	}
	retry := time.Now().Add(-time.Second) // immediately due again
	if err := s.CompleteDelivery(ctx, id, "", 500, "boom", &retry); err != nil {
		t.Fatal(err)
	}
	batch, _ = s.ClaimDueDeliveries(ctx, 10, time.Minute)
	if len(batch) != 1 || batch[0].Attempts != 1 {
		t.Fatalf("retry not claimable: %+v", batch)
	}
	_ = s.CompleteDelivery(ctx, id, store.DeliverySuccess, 200, "", nil)
	d, _ := s.GetDelivery(ctx, id)
	if d.Status != store.DeliverySuccess || d.Attempts != 2 || d.CompletedAt == nil {
		t.Fatalf("final state: %+v", d)
	}
}
