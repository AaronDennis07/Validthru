package server

import (
	"compress/gzip"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AaronDennis07/Validthru/internal/api"
	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/token"
)

const (
	maxAgentReportBody = 32 << 20 // 32 MiB
	maxChainLength     = 10
	maxLocationLength  = 1024
)

type agentView struct {
	store.Agent
	Online           bool `json:"online"`
	CertificateCount int  `json:"certificate_count"`
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request, _ *principal) {
	agents, err := s.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, "list agents", err)
		return
	}
	certs, err := s.Store.ListCertificates(r.Context(), store.CertFilter{SourceKind: store.SourceAgent})
	if err != nil {
		s.internalError(w, "list certificates", err)
		return
	}
	counts := map[int64]int{}
	for _, c := range certs {
		counts[c.SourceID]++
	}
	now := s.now()
	out := make([]agentView, 0, len(agents))
	for _, a := range agents {
		out = append(out, agentView{Agent: a, Online: a.Online(now), CertificateCount: counts[a.ID]})
	}
	writeJSON(w, http.StatusOK, out)
}

type agentRequest struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
}

func validateAgent(req *agentRequest) validationError {
	v := validationError{}
	req.Name = strings.TrimSpace(req.Name)
	if l := utf8.RuneCountInString(req.Name); l < 1 || l > 100 {
		v["name"] = "must be 1-100 characters"
	}
	if err := validLabels(req.Labels); err != nil {
		v["labels"] = err.Error()
	}
	if len(v) == 0 {
		return nil
	}
	return v
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request, _ *principal) {
	var req agentRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if v := validateAgent(&req); v != nil {
		writeValidation(w, v)
		return
	}
	tok := token.New(token.PrefixAgent)
	a, err := s.Store.CreateAgent(r.Context(), req.Name, token.Hash(tok), token.Display(tok), req.Labels)
	if errors.Is(err, store.ErrConflict) {
		writeValidation(w, validationError{"name": "an agent with this name already exists"})
		return
	}
	if err != nil {
		s.internalError(w, "create agent", err)
		return
	}
	// The plaintext token is returned exactly once.
	writeJSON(w, http.StatusCreated, map[string]any{"agent": a, "token": tok})
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req agentRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if v := validateAgent(&req); v != nil {
		writeValidation(w, v)
		return
	}
	err := s.Store.UpdateAgent(r.Context(), id, req.Name, req.Labels)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "agent not found")
	case errors.Is(err, store.ErrConflict):
		writeValidation(w, validationError{"name": "an agent with this name already exists"})
	case err != nil:
		s.internalError(w, "update agent", err)
	default:
		a, _ := s.Store.GetAgent(r.Context(), id)
		writeJSON(w, http.StatusOK, a)
	}
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.Store.DeleteAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		s.internalError(w, "delete agent", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotateAgentToken(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tok := token.New(token.PrefixAgent)
	err := s.Store.RotateAgentToken(r.Context(), id, token.Hash(tok), token.Display(tok))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		s.internalError(w, "rotate token", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok})
}

// handleAgentReport ingests an agent's certificate snapshot.
func (s *Server) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if !strings.HasPrefix(tok, token.PrefixAgent) {
		writeError(w, http.StatusUnauthorized, "agent token required")
		return
	}
	agent, err := s.Store.AgentByTokenHash(r.Context(), token.Hash(tok))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid agent token")
			return
		}
		s.internalError(w, "authenticate agent", err)
		return
	}

	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		// Limit both the compressed and decompressed size so a small
		// gzip bomb cannot exhaust memory.
		zr, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, maxAgentReportBody))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer zr.Close()
		r.Body = zr
	}
	var rep api.AgentReport
	if !decodeBody(w, r, &rep, maxAgentReportBody) {
		return
	}
	if len(rep.Certificates) > api.MaxReportCertificates {
		writeError(w, http.StatusRequestEntityTooLarge, "too many certificates in one report")
		return
	}
	interval := rep.Interval
	if interval <= 0 || interval > 7*24*3600 {
		interval = 3600
	}
	ctx := r.Context()
	if err := s.Store.TouchAgent(ctx, agent.ID, clip(rep.Agent.Hostname, 255), clip(rep.Agent.OS, 50),
		clip(rep.Agent.Arch, 50), clip(rep.Agent.Version, 50), s.clientIP(r), interval); err != nil {
		s.internalError(w, "touch agent", err)
		return
	}

	keep := make(map[string]bool, len(rep.Certificates))
	accepted, rejected := 0, 0
	for _, oc := range rep.Certificates {
		obs, err := observationFromReport(agent, &rep, &oc)
		if err != nil {
			rejected++
			s.Log.Warn("rejected agent certificate", "agent", agent.Name, "location", clip(oc.Location, 200), "err", err)
			continue
		}
		if keep[obs.Location] {
			continue // duplicate location in one report; first wins
		}
		keep[obs.Location] = true
		c, ch, err := s.Store.RecordObservation(ctx, *obs)
		if err != nil {
			s.internalError(w, "record observation", err)
			return
		}
		accepted++
		if err := s.Engine.CertificateObserved(ctx, c, ch); err != nil {
			s.Log.Error("evaluate alerts", "certificate", c.ID, "err", err)
		}
	}

	if removed, err := s.Store.RemoveAgentCertificatesExcept(ctx, agent.ID, keep); err != nil {
		s.Log.Error("remove stale agent certificates", "agent", agent.Name, "err", err)
	} else if removed > 0 {
		s.Log.Info("removed certificates no longer reported", "agent", agent.Name, "count", removed)
	}

	if a, err := s.Store.GetAgent(ctx, agent.ID); err == nil {
		if err := s.Engine.AgentSeen(ctx, a); err != nil {
			s.Log.Error("evaluate agent alerts", "agent", agent.Name, "err", err)
		}
	}
	s.Log.Debug("agent report", "agent", agent.Name, "accepted", accepted, "rejected", rejected)
	writeJSON(w, http.StatusOK, api.AgentReportResponse{Accepted: accepted, Rejected: rejected,
		ServerTime: s.now().UTC().Format(time.RFC3339)})
}

func observationFromReport(agent *store.Agent, rep *api.AgentReport, oc *api.ObservedCert) (*store.Observation, error) {
	loc := strings.TrimSpace(oc.Location)
	if loc == "" || len(loc) > maxLocationLength || !utf8.ValidString(loc) {
		return nil, errors.New("invalid location")
	}
	kind := oc.Kind
	if kind != api.KindFile && kind != api.KindEndpoint {
		return nil, errors.New("invalid kind")
	}

	// Server-side labels take precedence over agent-reported ones so an
	// administrator's labels cannot be overridden from a host.
	labels := map[string]string{}
	for k, v := range rep.Agent.Labels {
		labels[k] = v
	}
	for k, v := range oc.Labels {
		labels[k] = v
	}
	for k, v := range agent.Labels {
		labels[k] = v
	}
	if validLabels(labels) != nil {
		labels = agent.Labels
	}

	obs := &store.Observation{
		SourceKind: store.SourceAgent, SourceID: agent.ID, Location: loc, LocationKind: kind, Labels: labels,
	}
	if len(oc.PEM) == 0 {
		msg := clip(oc.Error, 1000)
		if msg == "" {
			msg = "agent reported no certificate"
		}
		obs.Error = msg
		return obs, nil
	}

	var chain []*x509.Certificate
	for _, p := range oc.PEM {
		certs, err := certinfo.ParseChain([]byte(p))
		if err != nil {
			return nil, err
		}
		chain = append(chain, certs...)
	}
	if len(chain) == 0 {
		return nil, certinfo.ErrNoCertificates
	}
	if len(chain) > maxChainLength {
		chain = chain[:maxChainLength]
	}
	info := certinfo.Extract(chain[0])
	obs.Info = &info
	// Re-encode from parsed certificates so only validated DER is stored.
	obs.PEMChain = certinfo.EncodePEM(chain)
	obs.ChainValid = oc.ChainValid
	obs.ChainError = clip(oc.ChainError, 1000)
	obs.HostnameValid = oc.HostnameValid
	obs.HostnameError = clip(oc.HostnameError, 1000)
	obs.TLSVersion = clip(oc.TLSVersion, 20)
	obs.Error = ""
	if oc.Error != "" {
		// Partial success (e.g. certificate read but chain incomplete) is
		// surfaced through the chain error rather than as a hard error.
		if obs.ChainError == "" {
			obs.ChainError = clip(oc.Error, 1000)
		}
	}
	return obs, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
