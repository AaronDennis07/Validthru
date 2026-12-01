package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Agent is a remote collector reporting private certificates.
type Agent struct {
	ID              int64             `json:"id"`
	Name            string            `json:"name"`
	TokenPrefix     string            `json:"token_prefix"`
	Hostname        string            `json:"hostname"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Version         string            `json:"version"`
	LastIP          string            `json:"last_ip"`
	IntervalSeconds int               `json:"interval_seconds"`
	Labels          map[string]string `json:"labels"`
	CreatedAt       time.Time         `json:"created_at"`
	LastSeenAt      *time.Time        `json:"last_seen_at"`
}

// OfflineAfter returns how long after the last report the agent is
// considered offline: two missed intervals plus slack, at least 15 minutes.
func (a *Agent) OfflineAfter() time.Duration {
	d := 2*time.Duration(a.IntervalSeconds)*time.Second + 5*time.Minute
	if d < 15*time.Minute {
		d = 15 * time.Minute
	}
	return d
}

// Online reports whether the agent has checked in recently.
func (a *Agent) Online(now time.Time) bool {
	return a.LastSeenAt != nil && now.Sub(*a.LastSeenAt) <= a.OfflineAfter()
}

const agentCols = `id, name, token_prefix, hostname, os, arch, version, last_ip, interval_seconds, labels, created_at, last_seen_at`

func scanAgent(r rowScanner) (*Agent, error) {
	var a Agent
	var labels string
	var created int64
	var seen sql.NullInt64
	if err := r.Scan(&a.ID, &a.Name, &a.TokenPrefix, &a.Hostname, &a.OS, &a.Arch, &a.Version, &a.LastIP,
		&a.IntervalSeconds, &labels, &created, &seen); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	a.Labels = decodeJSON[map[string]string](labels)
	if a.Labels == nil {
		a.Labels = map[string]string{}
	}
	a.CreatedAt = fromUnix(created)
	a.LastSeenAt = fromNull(seen)
	return &a, nil
}

// CreateAgent registers an agent with a token hash.
func (s *Store) CreateAgent(ctx context.Context, name, tokenHash, tokenPrefix string, labels map[string]string) (*Agent, error) {
	if labels == nil {
		labels = map[string]string{}
	}
	now := s.now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO agents(name, token_hash, token_prefix, labels, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, tokenHash, tokenPrefix, encodeJSON(labels), unix(now))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetAgent(ctx, id)
}

// GetAgent returns an agent by id.
func (s *Store) GetAgent(ctx context.Context, id int64) (*Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
}

// AgentByTokenHash authenticates an agent.
func (s *Store) AgentByTokenHash(ctx context.Context, hash string) (*Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE token_hash = ?`, hash))
}

// ListAgents returns all agents.
func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// UpdateAgent changes an agent's name and labels.
func (s *Store) UpdateAgent(ctx context.Context, id int64, name string, labels map[string]string) error {
	if labels == nil {
		labels = map[string]string{}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET name = ?, labels = ? WHERE id = ?`, name, encodeJSON(labels), id)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	_, err = s.GetAgent(ctx, id)
	return err
}

// RotateAgentToken replaces an agent's token.
func (s *Store) RotateAgentToken(ctx context.Context, id int64, hash, prefix string) error {
	return checkAffected(s.db.ExecContext(ctx, `UPDATE agents SET token_hash = ?, token_prefix = ? WHERE id = ?`, hash, prefix, id))
}

// TouchAgent records a check-in.
func (s *Store) TouchAgent(ctx context.Context, id int64, hostname, osName, arch, version, ip string, interval int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET hostname = ?, os = ?, arch = ?, version = ?, last_ip = ?,
		interval_seconds = ?, last_seen_at = ? WHERE id = ?`,
		hostname, osName, arch, version, ip, interval, unix(s.now()), id)
	return err
}

// DeleteAgent removes an agent and every certificate it reported.
func (s *Store) DeleteAgent(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE source_kind = 'agent' AND source_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_state WHERE subject = ?`, AgentSubject(id)); err != nil {
		return err
	}
	if err := checkAffected(tx.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, id)); err != nil {
		return err
	}
	return tx.Commit()
}
