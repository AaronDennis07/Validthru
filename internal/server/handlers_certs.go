package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/tlsscan"
	"github.com/AaronDennis07/Validthru/internal/version"
	"github.com/AaronDennis07/Validthru/internal/webhook"
)

// certView adds derived fields to a certificate for API responses.
type certView struct {
	store.Certificate
	Status        string `json:"status"`
	DaysRemaining *int   `json:"days_remaining"`
}

func view(c *store.Certificate, st store.Settings, now time.Time) certView {
	return certView{Certificate: *c, Status: c.Status(st, now), DaysRemaining: c.DaysRemaining(now)}
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request, _ *principal) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":                      version.Version,
		"commit":                       version.Commit,
		"events":                       alert.AllEvents,
		"formats":                      webhook.Formats,
		"protocols":                    []string{"tls", "smtp", "imap", "pop3", "ftp"},
		"base_url":                     s.Cfg.BaseURL,
		"min_monitor_interval_seconds": int(s.Cfg.MinMonitorInterval.Seconds()),
	})
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request, _ *principal) {
	q := r.URL.Query()
	f := store.CertFilter{SourceKind: q.Get("source")}
	if f.SourceKind != "" && f.SourceKind != store.SourceMonitor && f.SourceKind != store.SourceAgent {
		writeError(w, http.StatusBadRequest, "source must be monitor or agent")
		return
	}
	if sid := q.Get("source_id"); sid != "" {
		id, err := strconv.ParseInt(sid, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid source_id")
			return
		}
		f.SourceID = id
	}
	certs, err := s.Store.ListCertificates(r.Context(), f)
	if err != nil {
		s.internalError(w, "list certificates", err)
		return
	}
	st, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.internalError(w, "load settings", err)
		return
	}

	statuses := map[string]bool{}
	for _, v := range strings.Split(q.Get("status"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			statuses[v] = true
		}
	}
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	labelK, labelV, hasLabel := strings.Cut(q.Get("label"), "=")

	now := s.now()
	items := make([]certView, 0, len(certs))
	for i := range certs {
		c := &certs[i]
		v := view(c, st, now)
		if len(statuses) > 0 && !statuses[v.Status] {
			continue
		}
		if hasLabel && labelK != "" && c.Labels[labelK] != labelV {
			continue
		}
		if search != "" && !certMatchesSearch(c, search) {
			continue
		}
		items = append(items, v)
	}

	total := len(items)
	limit, offset := pagination(q.Get("limit"), q.Get("offset"), 100, 1000)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	writeJSON(w, http.StatusOK, map[string]any{"items": items[offset:end], "total": total, "limit": limit, "offset": offset})
}

func certMatchesSearch(c *store.Certificate, q string) bool {
	fields := append([]string{c.SubjectCN, c.Location, c.SourceName, c.IssuerCN, c.IssuerOrg, c.Fingerprint, c.Serial}, c.SANs...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func pagination(limitS, offsetS string, def, maxLimit int) (int, int) {
	limit, err := strconv.Atoi(limitS)
	if err != nil || limit <= 0 {
		limit = def
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	offset, err := strconv.Atoi(offsetS)
	if err != nil || offset < 0 {
		offset = 0
	}
	return limit, offset
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetCertificate(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}
	if err != nil {
		s.internalError(w, "get certificate", err)
		return
	}
	st, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.internalError(w, "load settings", err)
		return
	}
	events, err := s.Store.ListCertificateEvents(r.Context(), id, 100)
	if err != nil {
		s.internalError(w, "list events", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificate": view(c, st, s.now()), "events": events})
}

var unsafeFilename = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) handleCertificatePEM(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetCertificate(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && len(c.PEMChain) == 0) {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}
	if err != nil {
		s.internalError(w, "get certificate", err)
		return
	}
	name := unsafeFilename.ReplaceAllString(c.Name(), "_")
	if name == "" {
		name = "certificate"
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pem"`, name))
	for _, p := range c.PEMChain {
		_, _ = w.Write([]byte(p))
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, _ *principal) {
	ctx := r.Context()
	certs, err := s.Store.ListCertificates(ctx, store.CertFilter{})
	if err != nil {
		s.internalError(w, "list certificates", err)
		return
	}
	st, err := s.Store.GetSettings(ctx)
	if err != nil {
		s.internalError(w, "load settings", err)
		return
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		s.internalError(w, "list agents", err)
		return
	}
	monitors, err := s.Store.ListMonitors(ctx)
	if err != nil {
		s.internalError(w, "list monitors", err)
		return
	}
	deliveries, err := s.Store.ListDeliveries(ctx, 0, 8)
	if err != nil {
		s.internalError(w, "list deliveries", err)
		return
	}
	for i := range deliveries {
		deliveries[i].Payload = ""
	}

	now := s.now()
	counts := map[string]int{store.StatusOK: 0, store.StatusWarning: 0, store.StatusCritical: 0,
		store.StatusExpired: 0, store.StatusInvalid: 0, store.StatusError: 0}
	buckets := []struct {
		Label string `json:"label"`
		Count int    `json:"count"`
	}{{"Expired", 0}, {"< 7 days", 0}, {"7–30 days", 0}, {"30–90 days", 0}, {"> 90 days", 0}}
	attention := []certView{}
	issuers := map[string]int{}

	for i := range certs {
		c := &certs[i]
		v := view(c, st, now)
		counts[v.Status]++
		if v.Status != store.StatusOK {
			attention = append(attention, v)
		}
		if d := v.DaysRemaining; d != nil && c.HasCert() {
			switch {
			case !now.Before(*c.NotAfter):
				buckets[0].Count++
			case *d < 7:
				buckets[1].Count++
			case *d < 30:
				buckets[2].Count++
			case *d < 90:
				buckets[3].Count++
			default:
				buckets[4].Count++
			}
			name := c.IssuerOrg
			if name == "" {
				name = c.IssuerCN
			}
			if name == "" {
				name = "Unknown"
			}
			issuers[name]++
		}
	}
	if len(attention) > 10 {
		attention = attention[:10]
	}

	online, never := 0, 0
	for i := range agents {
		switch {
		case agents[i].LastSeenAt == nil:
			never++
		case agents[i].Online(now):
			online++
		}
	}
	enabledMonitors := 0
	for _, m := range monitors {
		if m.Enabled {
			enabledMonitors++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total":             len(certs),
		"counts":            counts,
		"buckets":           buckets,
		"attention":         attention,
		"issuers":           issuers,
		"monitors":          map[string]int{"total": len(monitors), "enabled": enabledMonitors},
		"agents":            map[string]int{"total": len(agents), "online": online, "offline": len(agents) - online - never, "never_connected": never},
		"recent_deliveries": deliveries,
		"settings":          st,
	})
}

func (s *Server) internalError(w http.ResponseWriter, op string, err error) {
	s.Log.Error(op, "err", err)
	writeError(w, http.StatusInternalServerError, "internal server error")
}

// --- monitors --------------------------------------------------------------

type monitorRequest struct {
	Name            string            `json:"name"`
	Target          string            `json:"target"` // convenience: "https://host:port" or "host[:port]"
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	ServerName      string            `json:"server_name"`
	Protocol        string            `json:"protocol"`
	IntervalSeconds int               `json:"interval_seconds"`
	Enabled         *bool             `json:"enabled"`
	Labels          map[string]string `json:"labels"`
}

func (s *Server) monitorFromRequest(req monitorRequest) (*store.Monitor, validationError) {
	v := validationError{}
	m := &store.Monitor{
		Name: strings.TrimSpace(req.Name), Host: strings.TrimSpace(req.Host), Port: req.Port,
		ServerName: strings.TrimSpace(req.ServerName), Protocol: strings.ToLower(strings.TrimSpace(req.Protocol)),
		IntervalSeconds: req.IntervalSeconds, Enabled: req.Enabled == nil || *req.Enabled, Labels: req.Labels,
	}
	if req.Target != "" {
		t, err := ParseTarget(req.Target)
		if err != nil {
			v["target"] = err.Error()
		} else {
			if m.Host == "" {
				m.Host = t.Host
			}
			if m.Port == 0 {
				m.Port = t.Port
			}
			if m.Protocol == "" {
				m.Protocol = string(t.Protocol)
			}
		}
	}
	if m.Protocol == "" {
		m.Protocol = "tls"
	}
	if !tlsscan.ValidProtocol(m.Protocol) {
		v["protocol"] = "must be one of tls, smtp, imap, pop3, ftp"
	}
	if m.Port == 0 {
		m.Port = tlsscan.DefaultPort(tlsscan.Protocol(m.Protocol))
	}
	if err := validHost(m.Host); err != nil {
		v["host"] = err.Error()
	}
	if m.ServerName != "" {
		if err := validHost(m.ServerName); err != nil {
			v["server_name"] = err.Error()
		}
	}
	if m.Port < 1 || m.Port > 65535 {
		v["port"] = "must be between 1 and 65535"
	}
	minI := int(s.Cfg.MinMonitorInterval.Seconds())
	if m.IntervalSeconds == 0 {
		m.IntervalSeconds = 3600
	}
	if m.IntervalSeconds < minI || m.IntervalSeconds > 7*24*3600 {
		v["interval_seconds"] = fmt.Sprintf("must be between %d and %d", minI, 7*24*3600)
	}
	if m.Name == "" {
		m.Name = m.Host
		if m.ServerName != "" {
			m.Name = m.ServerName
		}
	}
	if len(m.Name) > 200 {
		v["name"] = "must be at most 200 characters"
	}
	if err := validLabels(m.Labels); err != nil {
		v["labels"] = err.Error()
	}
	if len(v) > 0 {
		return nil, v
	}
	return m, nil
}

func (s *Server) handleListMonitors(w http.ResponseWriter, r *http.Request, _ *principal) {
	ms, err := s.Store.ListMonitors(r.Context())
	if err != nil {
		s.internalError(w, "list monitors", err)
		return
	}
	certs, err := s.Store.ListCertificates(r.Context(), store.CertFilter{SourceKind: store.SourceMonitor})
	if err != nil {
		s.internalError(w, "list certificates", err)
		return
	}
	st, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.internalError(w, "load settings", err)
		return
	}
	now := s.now()
	byMonitor := map[int64]certView{}
	for i := range certs {
		byMonitor[certs[i].SourceID] = view(&certs[i], st, now)
	}
	type item struct {
		store.Monitor
		Certificate *certView `json:"certificate"`
	}
	out := make([]item, 0, len(ms))
	for _, m := range ms {
		it := item{Monitor: m}
		if c, ok := byMonitor[m.ID]; ok {
			c := c
			it.Certificate = &c
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateMonitor(w http.ResponseWriter, r *http.Request, _ *principal) {
	var req monitorRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	m, v := s.monitorFromRequest(req)
	if v != nil {
		writeValidation(w, v)
		return
	}
	created, err := s.Store.CreateMonitor(r.Context(), m)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "a monitor for this endpoint already exists")
		return
	}
	if err != nil {
		s.internalError(w, "create monitor", err)
		return
	}
	s.Scheduler.Wake()
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleBulkCreateMonitors(w http.ResponseWriter, r *http.Request, _ *principal) {
	var req struct {
		Targets         []string          `json:"targets"`
		IntervalSeconds int               `json:"interval_seconds"`
		Labels          map[string]string `json:"labels"`
	}
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if len(req.Targets) == 0 || len(req.Targets) > 500 {
		writeValidation(w, validationError{"targets": "provide between 1 and 500 targets"})
		return
	}
	type result struct {
		Target  string         `json:"target"`
		Monitor *store.Monitor `json:"monitor,omitempty"`
		Error   string         `json:"error,omitempty"`
	}
	results := make([]result, 0, len(req.Targets))
	created := 0
	for _, t := range req.Targets {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		m, v := s.monitorFromRequest(monitorRequest{Target: t, IntervalSeconds: req.IntervalSeconds, Labels: req.Labels})
		if v != nil {
			results = append(results, result{Target: t, Error: v.Error()})
			continue
		}
		mm, err := s.Store.CreateMonitor(r.Context(), m)
		switch {
		case errors.Is(err, store.ErrConflict):
			results = append(results, result{Target: t, Error: "already monitored"})
		case err != nil:
			s.Log.Error("bulk create monitor", "target", t, "err", err)
			results = append(results, result{Target: t, Error: "internal error"})
		default:
			created++
			results = append(results, result{Target: t, Monitor: mm})
		}
	}
	if created > 0 {
		s.Scheduler.Wake()
	}
	writeJSON(w, http.StatusOK, map[string]any{"created": created, "results": results})
}

func (s *Server) handleGetMonitor(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := s.Store.GetMonitor(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if err != nil {
		s.internalError(w, "get monitor", err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleUpdateMonitor(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req monitorRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	m, v := s.monitorFromRequest(req)
	if v != nil {
		writeValidation(w, v)
		return
	}
	m.ID = id
	updated, err := s.Store.UpdateMonitor(r.Context(), m)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "monitor not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "a monitor for this endpoint already exists")
	case err != nil:
		s.internalError(w, "update monitor", err)
	default:
		s.Scheduler.Wake()
		writeJSON(w, http.StatusOK, updated)
	}
}

func (s *Server) handleDeleteMonitor(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.Store.DeleteMonitor(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if err != nil {
		s.internalError(w, "delete monitor", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleScanMonitor(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := s.Store.GetMonitor(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if err != nil {
		s.internalError(w, "get monitor", err)
		return
	}
	c, err := s.Scheduler.ScanAndRecord(r.Context(), m)
	if err != nil {
		s.internalError(w, "scan monitor", err)
		return
	}
	st, _ := s.Store.GetSettings(r.Context())
	writeJSON(w, http.StatusOK, view(c, st, s.now()))
}
