// Package api defines the wire types exchanged between the Validthru agent
// and server. Changes here must remain backwards compatible: older agents
// must keep working against newer servers.
package api

// AgentReportPath is the endpoint agents POST their reports to.
const AgentReportPath = "/api/v1/agent/report"

// MaxReportCertificates bounds the number of certificates in one report.
const MaxReportCertificates = 5000

// AgentReport is sent periodically by each agent. It is a complete snapshot:
// certificates previously reported by the agent but absent from the report
// are considered removed.
type AgentReport struct {
	Agent        AgentInfo      `json:"agent"`
	Interval     int            `json:"interval_seconds"`
	Certificates []ObservedCert `json:"certificates"`
}

// AgentInfo describes the host the agent runs on.
type AgentInfo struct {
	Hostname string            `json:"hostname"`
	OS       string            `json:"os"`
	Arch     string            `json:"arch"`
	Version  string            `json:"version"`
	Labels   map[string]string `json:"labels,omitempty"`
}

// Source kinds for observed certificates.
const (
	KindFile     = "file"
	KindEndpoint = "endpoint"
)

// ObservedCert is a certificate the agent found. The server parses the PEM
// itself; trust decisions are made by the agent because only it has access
// to the private CAs relevant to its environment.
type ObservedCert struct {
	Kind     string   `json:"kind"`
	Location string   `json:"location"`
	PEM      []string `json:"pem,omitempty"` // leaf first
	Error    string   `json:"error,omitempty"`

	ChainValid    *bool  `json:"chain_valid,omitempty"` // nil = not checked
	ChainError    string `json:"chain_error,omitempty"`
	HostnameValid *bool  `json:"hostname_valid,omitempty"`
	HostnameError string `json:"hostname_error,omitempty"`

	TLSVersion string            `json:"tls_version,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// AgentReportResponse is returned by the server.
type AgentReportResponse struct {
	Accepted   int    `json:"accepted"`
	Rejected   int    `json:"rejected"`
	ServerTime string `json:"server_time"`
}
