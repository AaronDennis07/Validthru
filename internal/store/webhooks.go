package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Webhook is a notification target plus the conditions that trigger it.
type Webhook struct {
	ID      int64             `json:"id"`
	Name    string            `json:"name"`
	URL     string            `json:"url"`
	Secret  string            `json:"secret,omitempty"`
	Format  string            `json:"format"`
	Headers map[string]string `json:"headers"`
	Enabled bool              `json:"enabled"`

	// Conditions.
	Events           []string          `json:"events"`
	ExpiryThresholds []int             `json:"expiry_thresholds"`
	FilterSource     string            `json:"filter_source"` // "", "monitor" or "agent"
	FilterLabels     map[string]string `json:"filter_labels"`
	FilterMatch      string            `json:"filter_match"` // glob matched against name, SANs and location

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const webhookCols = `id, name, url, secret, format, headers, events, expiry_thresholds, filter_source,
	filter_labels, filter_match, enabled, created_at, updated_at`

func scanWebhook(r rowScanner) (*Webhook, error) {
	var w Webhook
	var headers, events, thresholds, labels string
	var enabled int
	var created, updated int64
	if err := r.Scan(&w.ID, &w.Name, &w.URL, &w.Secret, &w.Format, &headers, &events, &thresholds,
		&w.FilterSource, &labels, &w.FilterMatch, &enabled, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	w.Headers = decodeJSON[map[string]string](headers)
	if w.Headers == nil {
		w.Headers = map[string]string{}
	}
	w.Events = decodeJSON[[]string](events)
	if w.Events == nil {
		w.Events = []string{}
	}
	w.ExpiryThresholds = decodeJSON[[]int](thresholds)
	if w.ExpiryThresholds == nil {
		w.ExpiryThresholds = []int{}
	}
	w.FilterLabels = decodeJSON[map[string]string](labels)
	if w.FilterLabels == nil {
		w.FilterLabels = map[string]string{}
	}
	w.Enabled = enabled == 1
	w.CreatedAt = fromUnix(created)
	w.UpdatedAt = fromUnix(updated)
	return &w, nil
}

func webhookArgs(w *Webhook) []any {
	return []any{w.Name, w.URL, w.Secret, w.Format, encodeJSON(orEmptyMap(w.Headers)), encodeJSON(orEmpty(w.Events)),
		encodeJSON(orEmptyInts(w.ExpiryThresholds)), w.FilterSource, encodeJSON(orEmptyMap(w.FilterLabels)),
		w.FilterMatch, boolInt(w.Enabled)}
}

// CreateWebhook inserts a webhook.
func (s *Store) CreateWebhook(ctx context.Context, w *Webhook) (*Webhook, error) {
	now := unix(s.now())
	res, err := s.db.ExecContext(ctx, `INSERT INTO webhooks(name, url, secret, format, headers, events, expiry_thresholds,
		filter_source, filter_labels, filter_match, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, append(webhookArgs(w), now, now)...)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetWebhook(ctx, id)
}

// UpdateWebhook replaces a webhook's fields.
func (s *Store) UpdateWebhook(ctx context.Context, w *Webhook) (*Webhook, error) {
	err := checkAffected(s.db.ExecContext(ctx, `UPDATE webhooks SET name = ?, url = ?, secret = ?, format = ?, headers = ?,
		events = ?, expiry_thresholds = ?, filter_source = ?, filter_labels = ?, filter_match = ?, enabled = ?,
		updated_at = ? WHERE id = ?`, append(webhookArgs(w), unix(s.now()), w.ID)...))
	if err != nil {
		return nil, err
	}
	return s.GetWebhook(ctx, w.ID)
}

// GetWebhook returns a webhook by id.
func (s *Store) GetWebhook(ctx context.Context, id int64) (*Webhook, error) {
	return scanWebhook(s.db.QueryRowContext(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE id = ?`, id))
}

// ListWebhooks returns all webhooks; with enabledOnly, only active ones.
func (s *Store) ListWebhooks(ctx context.Context, enabledOnly bool) ([]Webhook, error) {
	q := `SELECT ` + webhookCols + ` FROM webhooks`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

// DeleteWebhook removes a webhook (cascading to state and deliveries).
func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	return checkAffected(s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id))
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func orEmptyInts(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

func orEmptyMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// --- alert state -----------------------------------------------------------

// MarkFired records that a condition was notified. It returns false if it
// had already been recorded (i.e. the notification should be suppressed).
func (s *Store) MarkFired(ctx context.Context, webhookID int64, subject, key string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO alert_state(webhook_id, subject, event_key, fired_at) VALUES (?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, webhookID, subject, key, unix(s.now()))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ClearFired removes alert state whose key starts with keyPrefix for a
// subject across all webhooks, returning the webhook ids that had state
// (used to send "recovered" notifications only to those who were alerted).
func (s *Store) ClearFired(ctx context.Context, subject, keyPrefix string) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `DELETE FROM alert_state WHERE subject = ? AND substr(event_key, 1, ?) = ?
		RETURNING webhook_id`, subject, len(keyPrefix), keyPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[int64]bool{}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// FiredSubjects returns every subject that currently has alert state, so
// periodic sweeps can skip no-op clears.
func (s *Store) FiredSubjects(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT subject FROM alert_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var subj string
		if err := rows.Scan(&subj); err != nil {
			return nil, err
		}
		out[subj] = true
	}
	return out, rows.Err()
}

// --- deliveries ------------------------------------------------------------

// Delivery statuses.
const (
	DeliveryPending = "pending"
	DeliverySuccess = "success"
	DeliveryFailed  = "failed"
)

// Delivery is one queued or attempted webhook call.
type Delivery struct {
	ID            int64      `json:"id"`
	WebhookID     int64      `json:"webhook_id"`
	WebhookName   string     `json:"webhook_name"`
	EventID       string     `json:"event_id"`
	EventType     string     `json:"event_type"`
	Payload       string     `json:"payload,omitempty"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
	ResponseCode  int        `json:"response_code"`
	LastError     string     `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at"`
}

const deliveryCols = `d.id, d.webhook_id, COALESCE(w.name, ''), d.event_id, d.event_type, d.payload, d.status, d.attempts,
	d.next_attempt_at, d.response_code, d.last_error, d.created_at, d.completed_at`

func scanDelivery(r rowScanner) (*Delivery, error) {
	var d Delivery
	var next, created int64
	var completed sql.NullInt64
	if err := r.Scan(&d.ID, &d.WebhookID, &d.WebhookName, &d.EventID, &d.EventType, &d.Payload, &d.Status, &d.Attempts,
		&next, &d.ResponseCode, &d.LastError, &created, &completed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	d.NextAttemptAt = fromUnix(next)
	d.CreatedAt = fromUnix(created)
	d.CompletedAt = fromNull(completed)
	return &d, nil
}

// EnqueueDelivery queues a payload for a webhook.
func (s *Store) EnqueueDelivery(ctx context.Context, webhookID int64, eventID, eventType, payload string) (int64, error) {
	now := unix(s.now())
	res, err := s.db.ExecContext(ctx, `INSERT INTO webhook_deliveries(webhook_id, event_id, event_type, payload, status,
		next_attempt_at, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)`, webhookID, eventID, eventType, payload, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ClaimDueDeliveries leases up to limit pending deliveries for processing.
func (s *Store) ClaimDueDeliveries(ctx context.Context, limit int, lease time.Duration) ([]Delivery, error) {
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+deliveryCols+` FROM webhook_deliveries d
		LEFT JOIN webhooks w ON w.id = d.webhook_id
		WHERE d.status = 'pending' AND d.next_attempt_at <= ? ORDER BY d.next_attempt_at LIMIT ?`, unix(now), limit)
	if err != nil {
		return nil, err
	}
	var out []Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_deliveries SET next_attempt_at = ? WHERE id = ?`,
			unix(now.Add(lease)), d.ID); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// CompleteDelivery records an attempt. If retryAt is nil the delivery is
// finalised with the given status.
func (s *Store) CompleteDelivery(ctx context.Context, id int64, status string, code int, errMsg string, retryAt *time.Time) error {
	now := s.now()
	if retryAt != nil {
		_, err := s.db.ExecContext(ctx, `UPDATE webhook_deliveries SET attempts = attempts + 1, response_code = ?,
			last_error = ?, next_attempt_at = ? WHERE id = ?`, code, errMsg, unix(*retryAt), id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE webhook_deliveries SET attempts = attempts + 1, status = ?, response_code = ?,
		last_error = ?, completed_at = ? WHERE id = ?`, status, code, errMsg, unix(now), id)
	return err
}

// RetryDelivery resets a finished delivery to pending.
func (s *Store) RetryDelivery(ctx context.Context, id int64) error {
	return checkAffected(s.db.ExecContext(ctx, `UPDATE webhook_deliveries SET status = 'pending', attempts = 0,
		next_attempt_at = ?, completed_at = NULL WHERE id = ? AND status != 'pending'`, unix(s.now()), id))
}

// ListDeliveries returns recent deliveries, optionally for one webhook.
func (s *Store) ListDeliveries(ctx context.Context, webhookID int64, limit int) ([]Delivery, error) {
	q := `SELECT ` + deliveryCols + ` FROM webhook_deliveries d LEFT JOIN webhooks w ON w.id = d.webhook_id`
	var args []any
	if webhookID != 0 {
		q += ` WHERE d.webhook_id = ?`
		args = append(args, webhookID)
	}
	q += ` ORDER BY d.created_at DESC, d.id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// GetDelivery returns one delivery including its payload.
func (s *Store) GetDelivery(ctx context.Context, id int64) (*Delivery, error) {
	return scanDelivery(s.db.QueryRowContext(ctx, `SELECT `+deliveryCols+` FROM webhook_deliveries d
		LEFT JOIN webhooks w ON w.id = d.webhook_id WHERE d.id = ?`, id))
}
