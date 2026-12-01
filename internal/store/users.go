package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// User is a dashboard account. All users are administrators.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// CountUsers returns the number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateUser inserts a user.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) (*User, error) {
	now := s.now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO users(username, password_hash, created_at) VALUES (?, ?, ?)`,
		username, passwordHash, unix(now))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, PasswordHash: passwordHash, CreatedAt: now.UTC().Truncate(time.Second)}, nil
}

// CreateFirstUser inserts a user only if no users exist yet. It returns
// ErrConflict if setup has already been completed. The check and insert run
// in one transaction to prevent a race between concurrent setup requests.
func (s *Store) CreateFirstUser(ctx context.Context, username, passwordHash string) (*User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, ErrConflict
	}
	now := s.now()
	res, err := tx.ExecContext(ctx, `INSERT INTO users(username, password_hash, created_at) VALUES (?, ?, ?)`,
		username, passwordHash, unix(now))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, PasswordHash: passwordHash, CreatedAt: now.UTC().Truncate(time.Second)}, nil
}

func scanUser(r rowScanner) (*User, error) {
	var u User
	var created int64
	if err := r.Scan(&u.ID, &u.Username, &u.PasswordHash, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt = fromUnix(created)
	return &u, nil
}

// UserByUsername looks up a user (case-insensitive).
func (s *Store) UserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, password_hash, created_at FROM users WHERE username = ?`, username))
}

// UserByID looks up a user by id.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, password_hash, created_at FROM users WHERE id = ?`, id))
}

// ListUsers returns all users.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, password_hash, created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UpdateUserPassword sets a new password hash and revokes all sessions for
// that user except keepSession (pass "" to revoke all).
func (s *Store) UpdateUserPassword(ctx context.Context, id int64, hash, keepSessionHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkAffected(tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, id, keepSessionHash); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes a user, refusing to delete the last one.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastUser
	}
	if err := checkAffected(tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrLastUser prevents locking everyone out.
var ErrLastUser = errors.New("cannot delete the last user")

// --- sessions --------------------------------------------------------------

// CreateSession stores a session token hash.
func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, ttl time.Duration) error {
	now := s.now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		tokenHash, userID, unix(now), unix(now.Add(ttl)))
	return err
}

// SessionUser returns the user for a valid, unexpired session.
func (s *Store) SessionUser(ctx context.Context, tokenHash string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.password_hash, u.created_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_at > ?`, tokenHash, unix(s.now())))
}

// DeleteSession revokes a session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// --- API tokens ------------------------------------------------------------

// APIToken is a long-lived token for automation (API access).
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// CreateAPIToken stores a new API token.
func (s *Store) CreateAPIToken(ctx context.Context, name, hash, prefix string, createdBy int64) (*APIToken, error) {
	now := s.now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens(name, token_hash, prefix, created_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, hash, prefix, createdBy, unix(now))
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &APIToken{ID: id, Name: name, Prefix: prefix, CreatedAt: now.UTC().Truncate(time.Second)}, nil
}

// ListAPITokens returns all API tokens (without secrets).
func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, prefix, created_at, last_used_at FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &created, &used); err != nil {
			return nil, err
		}
		t.CreatedAt = fromUnix(created)
		t.LastUsedAt = fromNull(used)
		out = append(out, t)
	}
	return out, rows.Err()
}

// AuthenticateAPIToken checks a token hash and records its use.
func (s *Store) AuthenticateAPIToken(ctx context.Context, hash string) (*APIToken, error) {
	var t APIToken
	var created int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT id, name, prefix, created_at, last_used_at FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&t.ID, &t.Name, &t.Prefix, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt = fromUnix(created)
	t.LastUsedAt = fromNull(used)
	now := s.now()
	// Only write at most once a minute to avoid write amplification from
	// frequent scrapers.
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) > time.Minute {
		_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, unix(now), t.ID)
	}
	return &t, nil
}

// DeleteAPIToken revokes an API token.
func (s *Store) DeleteAPIToken(ctx context.Context, id int64) error {
	return checkAffected(s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id))
}

// --- settings --------------------------------------------------------------

// Settings are global tunables editable from the dashboard.
type Settings struct {
	WarningDays  int `json:"warning_days"`
	CriticalDays int `json:"critical_days"`
}

// DefaultSettings are used when nothing has been saved.
var DefaultSettings = Settings{WarningDays: 30, CriticalDays: 7}

// GetSettings loads settings, falling back to defaults.
func (s *Store) GetSettings(ctx context.Context) (Settings, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'global'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSettings, nil
	}
	if err != nil {
		return DefaultSettings, err
	}
	st := DefaultSettings
	st = decodeInto(v, st)
	return st, nil
}

func decodeInto(v string, st Settings) Settings {
	parsed := decodeJSON[*Settings](v)
	if parsed == nil {
		return st
	}
	if parsed.WarningDays > 0 {
		st.WarningDays = parsed.WarningDays
	}
	if parsed.CriticalDays > 0 {
		st.CriticalDays = parsed.CriticalDays
	}
	return st
}

// SaveSettings persists settings.
func (s *Store) SaveSettings(ctx context.Context, st Settings) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ('global', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, encodeJSON(st))
	return err
}

// PruneExpiredSessions deletes expired sessions.
func (s *Store) PruneExpiredSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, unix(s.now()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
