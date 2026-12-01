package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Monitor is a public (or server-reachable) TLS endpoint scanned by the
// server itself.
type Monitor struct {
	ID              int64             `json:"id"`
	Name            string            `json:"name"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	ServerName      string            `json:"server_name"`
	Protocol        string            `json:"protocol"`
	IntervalSeconds int               `json:"interval_seconds"`
	Enabled         bool              `json:"enabled"`
	Labels          map[string]string `json:"labels"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	LastScanAt      *time.Time        `json:"last_scan_at"`
	NextScanAt      time.Time         `json:"next_scan_at"`
}

const monitorCols = `id, name, host, port, server_name, protocol, interval_seconds, enabled, labels,
	created_at, updated_at, last_scan_at, next_scan_at`

func scanMonitor(r rowScanner) (*Monitor, error) {
	var m Monitor
	var labels string
	var enabled int
	var created, updated, next int64
	var last sql.NullInt64
	if err := r.Scan(&m.ID, &m.Name, &m.Host, &m.Port, &m.ServerName, &m.Protocol, &m.IntervalSeconds, &enabled,
		&labels, &created, &updated, &last, &next); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	m.Enabled = enabled == 1
	m.Labels = decodeJSON[map[string]string](labels)
	if m.Labels == nil {
		m.Labels = map[string]string{}
	}
	m.CreatedAt = fromUnix(created)
	m.UpdatedAt = fromUnix(updated)
	m.LastScanAt = fromNull(last)
	m.NextScanAt = fromUnix(next)
	return &m, nil
}

// CreateMonitor inserts a monitor scheduled for immediate scanning.
func (s *Store) CreateMonitor(ctx context.Context, m *Monitor) (*Monitor, error) {
	if m.Labels == nil {
		m.Labels = map[string]string{}
	}
	now := s.now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO monitors(name, host, port, server_name, protocol, interval_seconds,
		enabled, labels, created_at, updated_at, next_scan_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.Name, m.Host, m.Port, m.ServerName, m.Protocol, m.IntervalSeconds, boolInt(m.Enabled), encodeJSON(m.Labels),
		unix(now), unix(now), unix(now))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetMonitor(ctx, id)
}

// UpdateMonitor replaces a monitor's editable fields and schedules a rescan.
func (s *Store) UpdateMonitor(ctx context.Context, m *Monitor) (*Monitor, error) {
	if m.Labels == nil {
		m.Labels = map[string]string{}
	}
	now := s.now()
	err := checkAffected(s.db.ExecContext(ctx, `UPDATE monitors SET name = ?, host = ?, port = ?, server_name = ?,
		protocol = ?, interval_seconds = ?, enabled = ?, labels = ?, updated_at = ?, next_scan_at = ? WHERE id = ?`,
		m.Name, m.Host, m.Port, m.ServerName, m.Protocol, m.IntervalSeconds, boolInt(m.Enabled), encodeJSON(m.Labels),
		unix(now), unix(now), m.ID))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	// Endpoint identity may have changed; refresh the location on the
	// associated certificate row so history stays attached.
	if _, err := s.db.ExecContext(ctx, `UPDATE certificates SET location = ? WHERE source_kind = 'monitor' AND source_id = ?`,
		MonitorLocation(m), m.ID); err != nil {
		return nil, err
	}
	return s.GetMonitor(ctx, m.ID)
}

// MonitorLocation is the canonical location string for a monitor.
func MonitorLocation(m *Monitor) string {
	loc := m.Host + ":" + itoa(m.Port)
	if m.ServerName != "" && m.ServerName != m.Host {
		loc += " (" + m.ServerName + ")"
	}
	if m.Protocol != "" && m.Protocol != "tls" {
		loc = m.Protocol + "://" + loc
	}
	return loc
}

// GetMonitor returns a monitor by id.
func (s *Store) GetMonitor(ctx context.Context, id int64) (*Monitor, error) {
	return scanMonitor(s.db.QueryRowContext(ctx, `SELECT `+monitorCols+` FROM monitors WHERE id = ?`, id))
}

// ListMonitors returns all monitors.
func (s *Store) ListMonitors(ctx context.Context) ([]Monitor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+monitorCols+` FROM monitors ORDER BY name, host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Monitor
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// ClaimDueMonitors atomically selects up to limit enabled monitors whose
// next scan is due and pushes their next_scan_at forward by lease so that
// they are not picked up again while the scan is in flight.
func (s *Store) ClaimDueMonitors(ctx context.Context, limit int, lease time.Duration) ([]Monitor, error) {
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT `+monitorCols+` FROM monitors
		WHERE enabled = 1 AND next_scan_at <= ? ORDER BY next_scan_at LIMIT ?`, unix(now), limit)
	if err != nil {
		return nil, err
	}
	var out []Monitor
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, m := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE monitors SET next_scan_at = ? WHERE id = ?`, unix(now.Add(lease)), m.ID); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// CompleteMonitorScan records that a scan finished and schedules the next.
func (s *Store) CompleteMonitorScan(ctx context.Context, id int64, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE monitors SET last_scan_at = ?, next_scan_at = ? WHERE id = ?`,
		unix(s.now()), unix(next), id)
	return err
}

// ScheduleMonitorNow requests an immediate scan.
func (s *Store) ScheduleMonitorNow(ctx context.Context, id int64) error {
	return checkAffected(s.db.ExecContext(ctx, `UPDATE monitors SET next_scan_at = ? WHERE id = ?`, unix(s.now()), id))
}

// DeleteMonitor removes a monitor and its certificate row.
func (s *Store) DeleteMonitor(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE source_kind = 'monitor' AND source_id = ?`, id); err != nil {
		return err
	}
	if err := checkAffected(tx.ExecContext(ctx, `DELETE FROM monitors WHERE id = ?`, id)); err != nil {
		return err
	}
	return tx.Commit()
}

func itoa(i int) string { return strconv.Itoa(i) }
