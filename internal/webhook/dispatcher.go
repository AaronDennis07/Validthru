// Package webhook delivers queued notifications to HTTP endpoints with
// signing, retries and exponential backoff.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/version"
)

// Headers sent with every delivery.
const (
	HeaderSignature = "X-Validthru-Signature"
	HeaderEvent     = "X-Validthru-Event"
	HeaderDelivery  = "X-Validthru-Delivery"
	HeaderTimestamp = "X-Validthru-Timestamp"
)

// Backoff schedule between attempts; its length + 1 is the attempt limit.
var Backoff = []time.Duration{
	30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	1 * time.Hour, 2 * time.Hour, 4 * time.Hour,
}

// Dispatcher sends pending deliveries.
type Dispatcher struct {
	Store   *store.Store
	Log     *slog.Logger
	Workers int
	Client  *http.Client

	wake chan struct{}
	once sync.Once
}

// NewDispatcher constructs a dispatcher. With blockPrivate, connections
// to loopback, private, link-local and other non-public addresses are
// refused (checked after DNS resolution to defeat rebinding).
func NewDispatcher(s *store.Store, log *slog.Logger, workers int, blockPrivate bool) *Dispatcher {
	if workers <= 0 {
		workers = 4
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if blockPrivate {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !IsPublicIP(ip) {
				return fmt.Errorf("destination %s is not a public address (blocked by configuration)", host)
			}
			return nil
		}
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &Dispatcher{
		Store:   s,
		Log:     log,
		Workers: workers,
		Client: &http.Client{
			Transport: transport,
			Timeout:   20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (d *Dispatcher) init() {
	d.once.Do(func() { d.wake = make(chan struct{}, 1) })
}

// Wake triggers an immediate processing pass.
func (d *Dispatcher) Wake() {
	d.init()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run processes deliveries until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	d.init()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		d.processBatch(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-d.wake:
		}
	}
}

func (d *Dispatcher) processBatch(ctx context.Context) {
	for ctx.Err() == nil {
		batch, err := d.Store.ClaimDueDeliveries(ctx, d.Workers*4, 2*time.Minute)
		if err != nil {
			if ctx.Err() == nil {
				d.Log.Error("claim deliveries", "err", err)
			}
			return
		}
		if len(batch) == 0 {
			return
		}
		sem := make(chan struct{}, d.Workers)
		var wg sync.WaitGroup
		for _, del := range batch {
			sem <- struct{}{}
			wg.Add(1)
			go func(del store.Delivery) {
				defer wg.Done()
				defer func() { <-sem }()
				d.deliver(ctx, del)
			}(del)
		}
		wg.Wait()
	}
}

// Attempt is the outcome of a single HTTP attempt.
type Attempt struct {
	StatusCode int
	Err        error
	Retryable  bool
	RetryAfter time.Duration
}

func (d *Dispatcher) deliver(ctx context.Context, del store.Delivery) {
	// Use a detached context so in-flight attempts complete during
	// shutdown rather than being recorded as failures.
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	w, err := d.Store.GetWebhook(actx, del.WebhookID)
	if err != nil {
		_ = d.Store.CompleteDelivery(actx, del.ID, store.DeliveryFailed, 0, "webhook no longer exists", nil)
		return
	}

	res := d.Send(actx, w, del.EventID, del.EventType, []byte(del.Payload))
	attemptNo := del.Attempts + 1
	log := d.Log.With("webhook", w.Name, "event", del.EventType, "delivery", del.ID, "attempt", attemptNo)

	if res.Err == nil {
		_ = d.Store.CompleteDelivery(actx, del.ID, store.DeliverySuccess, res.StatusCode, "", nil)
		log.Info("webhook delivered", "status", res.StatusCode)
		return
	}
	msg := res.Err.Error()
	if res.Retryable && attemptNo <= len(Backoff) {
		wait := Backoff[attemptNo-1]
		if res.RetryAfter > wait {
			wait = res.RetryAfter
		}
		next := time.Now().Add(wait)
		_ = d.Store.CompleteDelivery(actx, del.ID, "", res.StatusCode, msg, &next)
		log.Warn("webhook delivery failed; will retry", "status", res.StatusCode, "err", msg, "retry_in", wait.String())
		return
	}
	_ = d.Store.CompleteDelivery(actx, del.ID, store.DeliveryFailed, res.StatusCode, msg, nil)
	log.Error("webhook delivery failed permanently", "status", res.StatusCode, "err", msg)
}

// Send performs one delivery attempt.
func (d *Dispatcher) Send(ctx context.Context, w *store.Webhook, eventID, eventType string, payload []byte) Attempt {
	body, err := Render(w.Format, payload)
	if err != nil {
		return Attempt{Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return Attempt{Err: fmt.Errorf("build request: %w", err)}
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", version.UserAgent("Webhook"))
	req.Header.Set(HeaderEvent, eventType)
	req.Header.Set(HeaderDelivery, eventID)
	req.Header.Set(HeaderTimestamp, ts)
	if w.Secret != "" {
		req.Header.Set(HeaderSignature, Sign(w.Secret, ts, body))
	}
	for k, v := range w.Headers {
		req.Header.Set(k, v)
	}

	resp, err := d.Client.Do(req)
	if err != nil {
		var dnsErr *net.DNSError
		retry := !(errors.As(err, &dnsErr) && dnsErr.IsNotFound)
		return Attempt{Err: err, Retryable: retry}
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return Attempt{StatusCode: resp.StatusCode}
	}
	a := Attempt{StatusCode: resp.StatusCode, Err: fmt.Errorf("HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(snippet))}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusRequestTimeout,
		resp.StatusCode == http.StatusTooEarly, resp.StatusCode >= 500:
		a.Retryable = true
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			a.RetryAfter = time.Duration(min(s, 3600)) * time.Second
		}
	}
	return a
}

// Sign computes the signature header value:
//
//	t=<unix timestamp>,v1=<hex(HMAC-SHA256(secret, "<timestamp>.<body>"))>
//
// Receivers should recompute it and reject timestamps older than a few
// minutes to prevent replay.
func Sign(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// IsPublicIP reports whether ip is a globally routable unicast address.
func IsPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	// Carrier-grade NAT 100.64.0.0/10.
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1]&0xc0 == 64 {
		return false
	}
	return true
}
