package webhook_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/webhook"
)

func sampleEvent(t *testing.T) []byte {
	eng := &alert.Engine{}
	b, err := json.Marshal(eng.TestEvent())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRenderFormatsProduceValidJSON(t *testing.T) {
	payload := sampleEvent(t)
	for _, f := range webhook.Formats {
		out, err := webhook.Render(f, payload)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var v map[string]any
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatalf("%s: invalid JSON: %v", f, err)
		}
		switch f {
		case webhook.FormatSlack, webhook.FormatGoogleChat:
			if _, ok := v["text"]; !ok {
				t.Errorf("%s: missing text", f)
			}
		case webhook.FormatDiscord:
			if _, ok := v["embeds"]; !ok {
				t.Errorf("discord: missing embeds")
			}
		case webhook.FormatTeams:
			if v["type"] != "message" {
				t.Errorf("teams: wrong type")
			}
		}
	}
}

func TestSign(t *testing.T) {
	body := []byte(`{"a":1}`)
	got := webhook.Sign("secret", "1700000000", body)
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte("1700000000." + string(body)))
	want := "t=1700000000,v1=" + hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("Sign = %s, want %s", got, want)
	}
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "::1": false, "fd00::1": false, "2606:4700::1111": true,
	} {
		if got := webhook.IsPublicIP(net.ParseIP(ip)); got != want {
			t.Errorf("IsPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func setup(t *testing.T, url string) (*store.Store, *store.Webhook, *webhook.Dispatcher) {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	w, err := s.CreateWebhook(ctx, &store.Webhook{Name: "w", URL: url, Secret: "s3cret", Format: "json", Enabled: true,
		Headers: map[string]string{"X-Custom": "yes"}})
	if err != nil {
		t.Fatal(err)
	}
	d := webhook.NewDispatcher(s, slog.New(slog.NewTextHandler(io.Discard, nil)), 2, false)
	return s, w, d
}

func TestSendSignsAndSetsHeaders(t *testing.T) {
	var got *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	_, hook, d := setup(t, srv.URL)

	res := d.Send(context.Background(), hook, "evt_1", "test", sampleEvent(t))
	if res.Err != nil || res.StatusCode != 200 {
		t.Fatalf("send: %+v", res)
	}
	ts := got.Header.Get(webhook.HeaderTimestamp)
	if got.Header.Get(webhook.HeaderSignature) != webhook.Sign("s3cret", ts, body) {
		t.Error("signature mismatch")
	}
	if got.Header.Get(webhook.HeaderEvent) != "test" || got.Header.Get("X-Custom") != "yes" {
		t.Errorf("headers: %v", got.Header)
	}
}

func TestClientErrorsAreNotRetried(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	defer srv.Close()
	_, hook, d := setup(t, srv.URL)
	res := d.Send(context.Background(), hook, "e", "test", sampleEvent(t))
	if res.Err == nil || res.Retryable {
		t.Fatalf("400 should fail permanently: %+v", res)
	}
}

func TestDispatcherRetriesServerErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	s, hook, d := setup(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := webhook.Backoff
	webhook.Backoff = []time.Duration{10 * time.Millisecond}
	defer func() { webhook.Backoff = old }()

	id, _ := s.EnqueueDelivery(ctx, hook.ID, "evt_1", "test", string(sampleEvent(t)))
	go d.Run(ctx)
	d.Wake()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		del, _ := s.GetDelivery(ctx, id)
		if del.Status == store.DeliverySuccess {
			if del.Attempts != 2 {
				t.Errorf("attempts = %d, want 2", del.Attempts)
			}
			return
		}
		if del.Status == store.DeliveryFailed {
			t.Fatalf("delivery failed: %s", del.LastError)
		}
		time.Sleep(50 * time.Millisecond)
		d.Wake()
	}
	t.Fatal("delivery did not succeed in time")
}

func TestBlockPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	s, hook, _ := setup(t, srv.URL)
	d := webhook.NewDispatcher(s, slog.New(slog.NewTextHandler(io.Discard, nil)), 1, true)
	res := d.Send(context.Background(), hook, "e", "test", sampleEvent(t))
	if res.Err == nil || !strings.Contains(res.Err.Error(), "not a public address") {
		t.Fatalf("expected private address to be blocked, got %+v", res)
	}
}
