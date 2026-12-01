package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/store"
)

// Engine evaluates conditions and enqueues webhook deliveries.
type Engine struct {
	Store   *store.Store
	Log     *slog.Logger
	BaseURL string
	// Notify, if set, is called after deliveries are enqueued so the
	// dispatcher can pick them up without waiting for its poll interval.
	Notify func()
	Now    func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// CertificateObserved evaluates all webhooks for a freshly observed
// certificate.
func (e *Engine) CertificateObserved(ctx context.Context, c *store.Certificate, ch store.Change) error {
	hooks, err := e.Store.ListWebhooks(ctx, true)
	if err != nil {
		return err
	}
	st, err := e.Store.GetSettings(ctx)
	if err != nil {
		return err
	}
	queued, err := e.evaluateCert(ctx, c, ch, hooks, st, nil)
	if queued > 0 && e.Notify != nil {
		e.Notify()
	}
	return err
}

// Sweep re-evaluates time-based conditions for every certificate (expiry
// thresholds are crossed with the passage of time, not only on scans) and
// checks agent liveness.
func (e *Engine) Sweep(ctx context.Context) error {
	hooks, err := e.Store.ListWebhooks(ctx, true)
	if err != nil {
		return err
	}
	st, err := e.Store.GetSettings(ctx)
	if err != nil {
		return err
	}
	certs, err := e.Store.ListCertificates(ctx, store.CertFilter{})
	if err != nil {
		return err
	}
	fired, err := e.Store.FiredSubjects(ctx)
	if err != nil {
		return err
	}
	total := 0
	for i := range certs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := e.evaluateCert(ctx, &certs[i], store.Change{}, hooks, st, fired)
		total += n
		if err != nil {
			e.Log.Error("evaluate certificate", "id", certs[i].ID, "err", err)
		}
	}
	agents, err := e.Store.ListAgents(ctx)
	if err != nil {
		return err
	}
	for i := range agents {
		n, err := e.evaluateAgent(ctx, &agents[i], hooks)
		total += n
		if err != nil {
			e.Log.Error("evaluate agent", "id", agents[i].ID, "err", err)
		}
	}
	if total > 0 && e.Notify != nil {
		e.Notify()
	}
	return nil
}

// AgentSeen clears an agent's offline condition after it reports.
func (e *Engine) AgentSeen(ctx context.Context, a *store.Agent) error {
	hooks, err := e.Store.ListWebhooks(ctx, true)
	if err != nil {
		return err
	}
	n, err := e.evaluateAgent(ctx, a, hooks)
	if n > 0 && e.Notify != nil {
		e.Notify()
	}
	return err
}

// evaluateCert evaluates one certificate. fired, when non-nil, lists the
// subjects that have alert state; others are known to have nothing to clear.
func (e *Engine) evaluateCert(ctx context.Context, c *store.Certificate, ch store.Change, hooks []store.Webhook,
	st store.Settings, fired map[string]bool) (int, error) {
	now := e.now()
	subject := store.CertSubject(c.ID)
	hasState := fired == nil || fired[subject]
	queued := 0
	byID := make(map[int64]*store.Webhook, len(hooks))
	for i := range hooks {
		byID[hooks[i].ID] = &hooks[i]
	}

	recovered := func(prefix, reason string) error {
		if !hasState {
			return nil
		}
		ids, err := e.Store.ClearFired(ctx, subject, prefix)
		if err != nil {
			return err
		}
		for _, id := range ids {
			w := byID[id]
			if w == nil || !subscribed(w, EventCertRecovered) {
				continue
			}
			ev := e.certEvent(EventCertRecovered, SeverityResolved, c, st, now,
				fmt.Sprintf("Resolved: %s (%s)", reason, c.Name()), map[string]any{"resolved": strings.TrimSuffix(prefix, ":")})
			if err := e.enqueue(ctx, w, ev); err != nil {
				return err
			}
			queued++
		}
		return nil
	}

	// Clear conditions that no longer hold.
	if c.LastError == "" {
		if err := recovered("error", "certificate can be retrieved again"); err != nil {
			return queued, err
		}
	}
	if !c.Invalid() {
		if err := recovered("invalid:", "certificate validates again"); err != nil {
			return queued, err
		}
	}
	if ch.Renewed {
		// State for the old certificate is obsolete; the renewal event
		// itself tells receivers the problem is solved.
		if _, err := e.Store.ClearFired(ctx, subject, "expiring:"); err != nil {
			return queued, err
		}
		if _, err := e.Store.ClearFired(ctx, subject, "expired:"); err != nil {
			return queued, err
		}
	}

	days := c.DaysRemaining(now)
	for i := range hooks {
		w := &hooks[i]
		if !MatchesCert(w, c) {
			continue
		}
		fire := func(key string, ev *Event) error {
			ok, err := e.Store.MarkFired(ctx, w.ID, subject, key)
			if err != nil || !ok {
				return err
			}
			if err := e.enqueue(ctx, w, ev); err != nil {
				return err
			}
			queued++
			return nil
		}

		if ch.Renewed && subscribed(w, EventCertRenewed) {
			data := map[string]any{"previous_fingerprint_sha256": ch.PrevFingerprint}
			if ch.PrevNotAfter != nil {
				data["previous_not_after"] = ch.PrevNotAfter
			}
			ev := e.certEvent(EventCertRenewed, SeverityInfo, c, st, now,
				fmt.Sprintf("Certificate for %s was renewed; now valid until %s", c.Name(), fmtDate(c.NotAfter)), data)
			if err := e.enqueue(ctx, w, ev); err != nil {
				return queued, err
			}
			queued++
		}

		if c.HasCert() && days != nil {
			if !now.Before(*c.NotAfter) {
				if subscribed(w, EventCertExpired) {
					ev := e.certEvent(EventCertExpired, SeverityCritical, c, st, now,
						fmt.Sprintf("Certificate for %s EXPIRED on %s", c.Name(), fmtDate(c.NotAfter)), nil)
					if err := fire("expired:"+c.Fingerprint, ev); err != nil {
						return queued, err
					}
				}
			} else if subscribed(w, EventCertExpiring) {
				if t, ok := crossedThreshold(*days, w.ExpiryThresholds); ok {
					sev := SeverityWarning
					if *days <= st.CriticalDays {
						sev = SeverityCritical
					}
					ev := e.certEvent(EventCertExpiring, sev, c, st, now,
						fmt.Sprintf("Certificate for %s expires in %s (%s)", c.Name(), plural(*days, "day"), fmtDate(c.NotAfter)),
						map[string]any{"threshold_days": t})
					if err := fire("expiring:"+c.Fingerprint+":"+strconv.Itoa(t), ev); err != nil {
						return queued, err
					}
				}
			}
		}

		if c.LastError != "" && subscribed(w, EventCertError) {
			ev := e.certEvent(EventCertError, SeverityCritical, c, st, now,
				fmt.Sprintf("Cannot retrieve certificate at %s: %s", c.Location, c.LastError),
				map[string]any{"error": c.LastError})
			if err := fire("error", ev); err != nil {
				return queued, err
			}
		}

		if c.HasCert() && c.Invalid() && subscribed(w, EventCertInvalid) {
			reason := c.InvalidReason()
			ev := e.certEvent(EventCertInvalid, SeverityCritical, c, st, now,
				fmt.Sprintf("Certificate for %s is invalid: %s", c.Name(), reason), map[string]any{"reason": reason})
			if err := fire("invalid:"+c.Fingerprint, ev); err != nil {
				return queued, err
			}
		}
	}
	return queued, nil
}

func (e *Engine) evaluateAgent(ctx context.Context, a *store.Agent, hooks []store.Webhook) (int, error) {
	if a.LastSeenAt == nil {
		return 0, nil // never connected; nothing to report yet
	}
	now := e.now()
	subject := store.AgentSubject(a.ID)
	queued := 0

	if a.Online(now) {
		ids, err := e.Store.ClearFired(ctx, subject, "offline")
		if err != nil {
			return 0, err
		}
		for _, id := range ids {
			for i := range hooks {
				w := &hooks[i]
				if w.ID != id || !subscribed(w, EventAgentRecover) {
					continue
				}
				ev := e.agentEvent(EventAgentRecover, SeverityResolved, a, now, fmt.Sprintf("Agent %s is reporting again", a.Name))
				if err := e.enqueue(ctx, w, ev); err != nil {
					return queued, err
				}
				queued++
			}
		}
		return queued, nil
	}

	for i := range hooks {
		w := &hooks[i]
		if !subscribed(w, EventAgentOffline) || !matchesAgent(w, a) {
			continue
		}
		ok, err := e.Store.MarkFired(ctx, w.ID, subject, "offline")
		if err != nil {
			return queued, err
		}
		if !ok {
			continue
		}
		ev := e.agentEvent(EventAgentOffline, SeverityCritical, a, now,
			fmt.Sprintf("Agent %s has not reported since %s", a.Name, a.LastSeenAt.Format(time.RFC3339)))
		if err := e.enqueue(ctx, w, ev); err != nil {
			return queued, err
		}
		queued++
	}
	return queued, nil
}

func (e *Engine) certEvent(typ, sev string, c *store.Certificate, st store.Settings, now time.Time, summary string, data map[string]any) *Event {
	return &Event{ID: NewEventID(), Type: typ, Severity: sev, Summary: summary, OccurredAt: now.UTC(),
		Certificate: certPayload(c, st, now, e.BaseURL), Data: data}
}

func (e *Engine) agentEvent(typ, sev string, a *store.Agent, now time.Time, summary string) *Event {
	return &Event{ID: NewEventID(), Type: typ, Severity: sev, Summary: summary, OccurredAt: now.UTC(),
		Agent: agentPayload(a, e.BaseURL)}
}

func (e *Engine) enqueue(ctx context.Context, w *store.Webhook, ev *Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := e.Store.EnqueueDelivery(ctx, w.ID, ev.ID, ev.Type, string(body)); err != nil {
		return err
	}
	e.Log.Info("notification queued", "webhook", w.Name, "event", ev.Type, "summary", ev.Summary)
	return nil
}

// TestEvent builds a sample event for the "send test" button.
func (e *Engine) TestEvent() *Event {
	now := e.now().UTC()
	exp := now.Add(13 * 24 * time.Hour)
	days := 13
	return &Event{
		ID: NewEventID(), Type: EventTest, Severity: SeverityInfo, OccurredAt: now,
		Summary: "Test notification from Validthru. If you can read this, the webhook works.",
		Certificate: &CertPayload{ID: 0, Name: "example.com", SubjectCN: "example.com", SANs: []string{"example.com", "www.example.com"},
			Issuer: "Example CA", Fingerprint: newHexToken(32), NotBefore: &now, NotAfter: &exp, DaysRemaining: &days,
			Status: store.StatusWarning, Location: "example.com:443", SourceKind: store.SourceMonitor, SourceName: "example",
			Labels: map[string]string{"env": "test"}},
	}
}

// crossedThreshold returns the smallest threshold t with days <= t.
func crossedThreshold(days int, thresholds []int) (int, bool) {
	ts := append([]int(nil), thresholds...)
	sort.Ints(ts)
	for _, t := range ts {
		if days <= t {
			return t, true
		}
	}
	return 0, false
}

func subscribed(w *store.Webhook, event string) bool {
	for _, e := range w.Events {
		if e == event {
			return true
		}
	}
	return false
}

func fmtDate(t *time.Time) string {
	if t == nil {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02 15:04 MST")
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

func itoa(i int64) string { return strconv.FormatInt(i, 10) }
