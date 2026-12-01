package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/certinfo"
)

// Source kinds.
const (
	SourceMonitor = "monitor"
	SourceAgent   = "agent"
)

// Certificate statuses, ordered roughly by severity.
const (
	StatusExpired  = "expired"
	StatusError    = "error"
	StatusInvalid  = "invalid"
	StatusCritical = "critical"
	StatusWarning  = "warning"
	StatusOK       = "ok"
)

// Certificate is the latest known state of a certificate at a location.
type Certificate struct {
	ID           int64  `json:"id"`
	SourceKind   string `json:"source_kind"`
	SourceID     int64  `json:"source_id"`
	SourceName   string `json:"source_name"`
	Location     string `json:"location"`
	LocationKind string `json:"location_kind"`

	Fingerprint        string     `json:"fingerprint_sha256"`
	SubjectCN          string     `json:"subject_cn"`
	Subject            string     `json:"subject"`
	SANs               []string   `json:"sans"`
	IssuerCN           string     `json:"issuer_cn"`
	IssuerOrg          string     `json:"issuer_org"`
	Issuer             string     `json:"issuer"`
	Serial             string     `json:"serial"`
	NotBefore          *time.Time `json:"not_before"`
	NotAfter           *time.Time `json:"not_after"`
	KeyAlgorithm       string     `json:"key_algorithm"`
	KeySize            int        `json:"key_size"`
	SignatureAlgorithm string     `json:"signature_algorithm"`
	IsCA               bool       `json:"is_ca"`
	SelfSigned         bool       `json:"self_signed"`

	ChainValid    *bool  `json:"chain_valid"`
	ChainError    string `json:"chain_error"`
	HostnameValid *bool  `json:"hostname_valid"`
	HostnameError string `json:"hostname_error"`
	TLSVersion    string `json:"tls_version"`

	PEMChain  []string          `json:"pem_chain,omitempty"`
	Labels    map[string]string `json:"labels"`
	LastError string            `json:"last_error"`

	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// HasCert reports whether a certificate has ever been observed.
func (c *Certificate) HasCert() bool { return c.Fingerprint != "" && c.NotAfter != nil }

// Name returns the most useful display name.
func (c *Certificate) Name() string {
	if c.SubjectCN != "" {
		return c.SubjectCN
	}
	if len(c.SANs) > 0 {
		return c.SANs[0]
	}
	return c.Location
}

// DaysRemaining returns days until expiry, or nil if unknown.
func (c *Certificate) DaysRemaining(now time.Time) *int {
	if c.NotAfter == nil {
		return nil
	}
	d := certinfo.DaysRemaining(*c.NotAfter, now)
	return &d
}

// Invalid reports whether chain or hostname verification failed.
func (c *Certificate) Invalid() bool {
	return (c.ChainValid != nil && !*c.ChainValid) || (c.HostnameValid != nil && !*c.HostnameValid)
}

// InvalidReason describes why the certificate is invalid.
func (c *Certificate) InvalidReason() string {
	var parts []string
	if c.ChainValid != nil && !*c.ChainValid {
		parts = append(parts, c.ChainError)
	}
	if c.HostnameValid != nil && !*c.HostnameValid {
		parts = append(parts, c.HostnameError)
	}
	return strings.Join(parts, "; ")
}

// Status derives the overall status.
func (c *Certificate) Status(st Settings, now time.Time) string {
	if !c.HasCert() {
		return StatusError
	}
	if !now.Before(*c.NotAfter) {
		return StatusExpired
	}
	if c.LastError != "" {
		return StatusError
	}
	if c.Invalid() {
		return StatusInvalid
	}
	days := certinfo.DaysRemaining(*c.NotAfter, now)
	switch {
	case days <= st.CriticalDays:
		return StatusCritical
	case days <= st.WarningDays:
		return StatusWarning
	}
	return StatusOK
}

// Subject returns the alert-state subject key for a certificate.
func CertSubject(id int64) string { return fmt.Sprintf("cert:%d", id) }

// AgentSubject returns the alert-state subject key for an agent.
func AgentSubject(id int64) string { return fmt.Sprintf("agent:%d", id) }

// MonitorSubject returns the alert-state subject key for a monitor.
func MonitorSubject(id int64) string { return fmt.Sprintf("monitor:%d", id) }

const certCols = `c.id, c.source_kind, c.source_id, COALESCE(m.name, a.name, ''), c.location, c.location_kind,
	c.fingerprint, c.subject_cn, c.subject, c.sans, c.issuer_cn, c.issuer_org, c.issuer, c.serial,
	c.not_before, c.not_after, c.key_algorithm, c.key_size, c.signature_algorithm, c.is_ca, c.self_signed,
	c.chain_valid, c.chain_error, c.hostname_valid, c.hostname_error, c.tls_version, c.labels, c.last_error,
	c.first_seen_at, c.last_seen_at`

const certFrom = ` FROM certificates c
	LEFT JOIN monitors m ON c.source_kind = 'monitor' AND m.id = c.source_id
	LEFT JOIN agents a ON c.source_kind = 'agent' AND a.id = c.source_id`

func scanCert(r rowScanner, withPEM bool) (*Certificate, error) {
	var c Certificate
	var sans, labels, pemChain string
	var nb, na, cv, hv sql.NullInt64
	var isCA, selfSigned int
	var first, last int64
	dest := []any{&c.ID, &c.SourceKind, &c.SourceID, &c.SourceName, &c.Location, &c.LocationKind,
		&c.Fingerprint, &c.SubjectCN, &c.Subject, &sans, &c.IssuerCN, &c.IssuerOrg, &c.Issuer, &c.Serial,
		&nb, &na, &c.KeyAlgorithm, &c.KeySize, &c.SignatureAlgorithm, &isCA, &selfSigned,
		&cv, &c.ChainError, &hv, &c.HostnameError, &c.TLSVersion, &labels, &c.LastError, &first, &last}
	if withPEM {
		dest = append(dest, &pemChain)
	}
	if err := r.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	c.SANs = decodeJSON[[]string](sans)
	if c.SANs == nil {
		c.SANs = []string{}
	}
	c.Labels = decodeJSON[map[string]string](labels)
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	if withPEM {
		c.PEMChain = decodeJSON[[]string](pemChain)
	}
	c.NotBefore = fromNull(nb)
	c.NotAfter = fromNull(na)
	c.IsCA = isCA == 1
	c.SelfSigned = selfSigned == 1
	c.ChainValid = nullBool(cv)
	c.HostnameValid = nullBool(hv)
	c.FirstSeenAt = fromUnix(first)
	c.LastSeenAt = fromUnix(last)
	return &c, nil
}

func nullBool(n sql.NullInt64) *bool {
	if !n.Valid {
		return nil
	}
	b := n.Int64 == 1
	return &b
}

func boolPtrInt(b *bool) any {
	if b == nil {
		return nil
	}
	return boolInt(*b)
}

// GetCertificate returns a certificate including its PEM chain.
func (s *Store) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	return scanCert(s.db.QueryRowContext(ctx, `SELECT `+certCols+`, c.pem_chain`+certFrom+` WHERE c.id = ?`, id), true)
}

// CertFilter narrows certificate listings.
type CertFilter struct {
	SourceKind string
	SourceID   int64
}

// ListCertificates returns certificates (without PEM) ordered by expiry.
func (s *Store) ListCertificates(ctx context.Context, f CertFilter) ([]Certificate, error) {
	q := `SELECT ` + certCols + certFrom + ` WHERE 1=1`
	var args []any
	if f.SourceKind != "" {
		q += ` AND c.source_kind = ?`
		args = append(args, f.SourceKind)
	}
	if f.SourceID != 0 {
		q += ` AND c.source_id = ?`
		args = append(args, f.SourceID)
	}
	q += ` ORDER BY c.not_after IS NULL DESC, c.not_after ASC, c.id ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Certificate{}
	for rows.Next() {
		c, err := scanCert(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// Observation is one look at a location, successful or not.
type Observation struct {
	SourceKind   string
	SourceID     int64
	Location     string
	LocationKind string

	Info          *certinfo.Info // nil when Error is set and nothing was retrieved
	PEMChain      []string
	ChainValid    *bool
	ChainError    string
	HostnameValid *bool
	HostnameError string
	TLSVersion    string
	Labels        map[string]string
	Error         string
}

// Change summarises what an observation changed.
type Change struct {
	New             bool
	Renewed         bool // fingerprint changed from a previous certificate
	PrevFingerprint string
	PrevNotAfter    *time.Time
	ErrorStarted    bool
	ErrorCleared    bool
}

// RecordObservation upserts the certificate row for (source, location),
// records history events, and reports what changed.
func (s *Store) RecordObservation(ctx context.Context, o Observation) (*Certificate, Change, error) {
	var ch Change
	now := s.now()
	if o.Labels == nil {
		o.Labels = map[string]string{}
	}
	if o.LocationKind == "" {
		o.LocationKind = "endpoint"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ch, err
	}
	defer tx.Rollback()

	var id int64
	var prevFP, prevErr string
	var prevNA sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT id, fingerprint, not_after, last_error FROM certificates
		WHERE source_kind = ? AND source_id = ? AND location = ?`, o.SourceKind, o.SourceID, o.Location).
		Scan(&id, &prevFP, &prevNA, &prevErr)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, ch, err
	}
	ch.PrevFingerprint = prevFP
	ch.PrevNotAfter = fromNull(prevNA)

	switch {
	case o.Info == nil:
		// Failed observation: keep the last known certificate, record error.
		if !exists {
			res, err := tx.ExecContext(ctx, `INSERT INTO certificates(source_kind, source_id, location, location_kind,
				labels, last_error, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				o.SourceKind, o.SourceID, o.Location, o.LocationKind, encodeJSON(o.Labels), o.Error, unix(now), unix(now))
			if err != nil {
				return nil, ch, err
			}
			id, _ = res.LastInsertId()
			ch.New = true
		} else if _, err := tx.ExecContext(ctx, `UPDATE certificates SET last_error = ?, labels = ? WHERE id = ?`,
			o.Error, encodeJSON(o.Labels), id); err != nil {
			return nil, ch, err
		}
		if prevErr == "" {
			ch.ErrorStarted = true
			if err := insertEvent(ctx, tx, id, "error", prevFP, ch.PrevNotAfter, o.Error, now); err != nil {
				return nil, ch, err
			}
		}

	default:
		i := o.Info
		args := []any{o.LocationKind, i.Fingerprint, i.SubjectCN, i.Subject, encodeJSON(nonNil(i.SANs)), i.IssuerCN,
			i.IssuerOrg, i.Issuer, i.Serial, unix(i.NotBefore), unix(i.NotAfter), i.KeyAlgorithm, i.KeySize,
			i.SignatureAlgorithm, boolInt(i.IsCA), boolInt(i.SelfSigned), boolPtrInt(o.ChainValid), o.ChainError,
			boolPtrInt(o.HostnameValid), o.HostnameError, o.TLSVersion, encodeJSON(nonNil(o.PEMChain)),
			encodeJSON(o.Labels), unix(now)}
		if !exists {
			res, err := tx.ExecContext(ctx, `INSERT INTO certificates(location_kind, fingerprint, subject_cn, subject,
				sans, issuer_cn, issuer_org, issuer, serial, not_before, not_after, key_algorithm, key_size,
				signature_algorithm, is_ca, self_signed, chain_valid, chain_error, hostname_valid, hostname_error,
				tls_version, pem_chain, labels, last_seen_at, last_error, first_seen_at, source_kind, source_id, location)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`,
				append(args, unix(now), o.SourceKind, o.SourceID, o.Location)...)
			if err != nil {
				return nil, ch, err
			}
			id, _ = res.LastInsertId()
			ch.New = true
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE certificates SET location_kind = ?, fingerprint = ?, subject_cn = ?,
				subject = ?, sans = ?, issuer_cn = ?, issuer_org = ?, issuer = ?, serial = ?, not_before = ?, not_after = ?,
				key_algorithm = ?, key_size = ?, signature_algorithm = ?, is_ca = ?, self_signed = ?, chain_valid = ?,
				chain_error = ?, hostname_valid = ?, hostname_error = ?, tls_version = ?, pem_chain = ?, labels = ?,
				last_seen_at = ?, last_error = '' WHERE id = ?`, append(args, id)...); err != nil {
				return nil, ch, err
			}
		}
		if prevFP == "" {
			if err := insertEvent(ctx, tx, id, "discovered", i.Fingerprint, &i.NotAfter, "certificate first observed", now); err != nil {
				return nil, ch, err
			}
		} else if prevFP != i.Fingerprint {
			ch.Renewed = true
			msg := "certificate changed"
			if ch.PrevNotAfter != nil {
				msg = fmt.Sprintf("certificate replaced (previous expiry %s)", ch.PrevNotAfter.Format(time.DateOnly))
			}
			if err := insertEvent(ctx, tx, id, "renewed", i.Fingerprint, &i.NotAfter, msg, now); err != nil {
				return nil, ch, err
			}
		}
		if prevErr != "" && exists {
			ch.ErrorCleared = true
			if err := insertEvent(ctx, tx, id, "recovered", i.Fingerprint, &i.NotAfter, "observation succeeded again", now); err != nil {
				return nil, ch, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, ch, err
	}
	c, err := s.GetCertificate(ctx, id)
	return c, ch, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func insertEvent(ctx context.Context, tx *sql.Tx, certID int64, typ, fp string, notAfter *time.Time, msg string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO certificate_events(certificate_id, type, fingerprint, not_after, message, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, certID, typ, fp, nullUnix(notAfter), msg, unix(now))
	return err
}

// CertificateEvent is a history entry.
type CertificateEvent struct {
	ID          int64      `json:"id"`
	Type        string     `json:"type"`
	Fingerprint string     `json:"fingerprint_sha256"`
	NotAfter    *time.Time `json:"not_after"`
	Message     string     `json:"message"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ListCertificateEvents returns recent history for a certificate.
func (s *Store) ListCertificateEvents(ctx context.Context, certID int64, limit int) ([]CertificateEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, type, fingerprint, not_after, message, created_at
		FROM certificate_events WHERE certificate_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, certID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertificateEvent{}
	for rows.Next() {
		var e CertificateEvent
		var na sql.NullInt64
		var created int64
		if err := rows.Scan(&e.ID, &e.Type, &e.Fingerprint, &na, &e.Message, &created); err != nil {
			return nil, err
		}
		e.NotAfter = fromNull(na)
		e.CreatedAt = fromUnix(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// RemoveAgentCertificatesExcept deletes certificates of an agent whose
// locations are not in keep. It returns the number removed.
func (s *Store) RemoveAgentCertificatesExcept(ctx context.Context, agentID int64, keep map[string]bool) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, location FROM certificates WHERE source_kind = 'agent' AND source_id = ?`, agentID)
	if err != nil {
		return 0, err
	}
	var stale []int64
	for rows.Next() {
		var id int64
		var loc string
		if err := rows.Scan(&id, &loc); err != nil {
			rows.Close()
			return 0, err
		}
		if !keep[loc] {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range stale {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id); err != nil {
			return 0, err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM alert_state WHERE subject = ?`, CertSubject(id)); err != nil {
			return 0, err
		}
	}
	return len(stale), nil
}

// Prune removes old history, finished deliveries, expired sessions and
// orphaned alert state.
func (s *Store) Prune(ctx context.Context, eventRetention, deliveryRetention time.Duration) error {
	now := s.now()
	stmts := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM certificate_events WHERE created_at < ?`, []any{unix(now.Add(-eventRetention))}},
		{`DELETE FROM webhook_deliveries WHERE status != 'pending' AND created_at < ?`, []any{unix(now.Add(-deliveryRetention))}},
		{`DELETE FROM sessions WHERE expires_at <= ?`, []any{unix(now)}},
		{`DELETE FROM alert_state WHERE subject LIKE 'cert:%'
			AND CAST(substr(subject, 6) AS INTEGER) NOT IN (SELECT id FROM certificates)`, nil},
		{`DELETE FROM alert_state WHERE subject LIKE 'monitor:%'
			AND CAST(substr(subject, 9) AS INTEGER) NOT IN (SELECT id FROM monitors)`, nil},
	}
	for _, st := range stmts {
		if _, err := s.db.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	return nil
}
