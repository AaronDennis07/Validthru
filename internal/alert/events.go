// Package alert evaluates webhook conditions against certificate and agent
// state and enqueues notifications. Notifications are de-duplicated through
// persistent alert state so each condition is reported once, and a
// "recovered" event is sent when it clears.
package alert

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/AaronDennis07/Validthru/internal/store"
)

// Event types a webhook can subscribe to.
const (
	EventCertExpiring  = "certificate.expiring"
	EventCertExpired   = "certificate.expired"
	EventCertInvalid   = "certificate.invalid"
	EventCertError     = "certificate.error"
	EventCertRenewed   = "certificate.renewed"
	EventCertRecovered = "certificate.recovered"
	EventAgentOffline  = "agent.offline"
	EventAgentRecover  = "agent.recovered"
	EventTest          = "test"
)

// AllEvents lists subscribable events in display order.
var AllEvents = []string{
	EventCertExpiring, EventCertExpired, EventCertInvalid, EventCertError,
	EventCertRenewed, EventCertRecovered, EventAgentOffline, EventAgentRecover,
}

// ValidEvent reports whether e is a subscribable event.
func ValidEvent(e string) bool {
	for _, v := range AllEvents {
		if v == e {
			return true
		}
	}
	return false
}

// Severity levels included in payloads to make routing easy for receivers.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
	SeverityResolved = "resolved"
)

// Event is the generic JSON payload delivered to webhooks.
type Event struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Severity    string         `json:"severity"`
	Summary     string         `json:"summary"`
	OccurredAt  time.Time      `json:"occurred_at"`
	Certificate *CertPayload   `json:"certificate,omitempty"`
	Agent       *AgentPayload  `json:"agent,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// CertPayload is the certificate representation in events.
type CertPayload struct {
	ID            int64             `json:"id"`
	Name          string            `json:"name"`
	SubjectCN     string            `json:"subject_cn"`
	SANs          []string          `json:"sans"`
	Issuer        string            `json:"issuer"`
	Serial        string            `json:"serial"`
	Fingerprint   string            `json:"fingerprint_sha256"`
	NotBefore     *time.Time        `json:"not_before"`
	NotAfter      *time.Time        `json:"not_after"`
	DaysRemaining *int              `json:"days_remaining"`
	Status        string            `json:"status"`
	Location      string            `json:"location"`
	SourceKind    string            `json:"source_kind"`
	SourceID      int64             `json:"source_id"`
	SourceName    string            `json:"source_name"`
	Labels        map[string]string `json:"labels"`
	URL           string            `json:"url,omitempty"`
}

// AgentPayload is the agent representation in events.
type AgentPayload struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Hostname   string            `json:"hostname"`
	LastSeenAt *time.Time        `json:"last_seen_at"`
	Labels     map[string]string `json:"labels"`
	URL        string            `json:"url,omitempty"`
}

// NewEventID returns a random event id.
func NewEventID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}

func certPayload(c *store.Certificate, st store.Settings, now time.Time, baseURL string) *CertPayload {
	issuer := c.IssuerCN
	if c.IssuerOrg != "" && c.IssuerOrg != issuer {
		if issuer != "" {
			issuer += " (" + c.IssuerOrg + ")"
		} else {
			issuer = c.IssuerOrg
		}
	}
	p := &CertPayload{
		ID: c.ID, Name: c.Name(), SubjectCN: c.SubjectCN, SANs: c.SANs, Issuer: issuer, Serial: c.Serial,
		Fingerprint: c.Fingerprint, NotBefore: c.NotBefore, NotAfter: c.NotAfter, DaysRemaining: c.DaysRemaining(now),
		Status: c.Status(st, now), Location: c.Location, SourceKind: c.SourceKind, SourceID: c.SourceID,
		SourceName: c.SourceName, Labels: c.Labels,
	}
	if baseURL != "" {
		p.URL = baseURL + "/#/certificates/" + itoa(c.ID)
	}
	return p
}

func agentPayload(a *store.Agent, baseURL string) *AgentPayload {
	p := &AgentPayload{ID: a.ID, Name: a.Name, Hostname: a.Hostname, LastSeenAt: a.LastSeenAt, Labels: a.Labels}
	if baseURL != "" {
		p.URL = baseURL + "/#/agents"
	}
	return p
}

func newHexToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
