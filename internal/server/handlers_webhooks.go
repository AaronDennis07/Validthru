package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/AaronDennis07/Validthru/internal/alert"
	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/token"
	"github.com/AaronDennis07/Validthru/internal/webhook"
)

type webhookRequest struct {
	Name             string            `json:"name"`
	URL              string            `json:"url"`
	Secret           *string           `json:"secret"` // nil keeps existing (on update) or generates one (on create)
	Format           string            `json:"format"`
	Headers          map[string]string `json:"headers"`
	Enabled          *bool             `json:"enabled"`
	Events           []string          `json:"events"`
	ExpiryThresholds []int             `json:"expiry_thresholds"`
	FilterSource     string            `json:"filter_source"`
	FilterLabels     map[string]string `json:"filter_labels"`
	FilterMatch      string            `json:"filter_match"`
}

var forbiddenHeaders = map[string]bool{
	"host": true, "content-length": true, "content-type": true, "transfer-encoding": true, "connection": true,
	"user-agent": true, "x-validthru-signature": true, "x-validthru-event": true, "x-validthru-delivery": true,
	"x-validthru-timestamp": true,
}

func validateWebhook(req *webhookRequest) validationError {
	v := validationError{}
	req.Name = strings.TrimSpace(req.Name)
	if l := utf8.RuneCountInString(req.Name); l < 1 || l > 100 {
		v["name"] = "must be 1-100 characters"
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		v["url"] = "must be an absolute http(s) URL"
	} else if len(req.URL) > 2048 {
		v["url"] = "is too long"
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.Format == "" {
		req.Format = webhook.FormatJSON
	}
	if !webhook.ValidFormat(req.Format) {
		v["format"] = "must be one of " + strings.Join(webhook.Formats, ", ")
	}
	if req.Secret != nil && len(*req.Secret) > 256 {
		v["secret"] = "must be at most 256 characters"
	}
	if len(req.Headers) > 20 {
		v["headers"] = "at most 20 headers"
	}
	for k, val := range req.Headers {
		if forbiddenHeaders[strings.ToLower(k)] {
			v["headers"] = fmt.Sprintf("header %q cannot be overridden", k)
		} else if !validHeaderName(k) || strings.ContainsAny(val, "\r\n") {
			v["headers"] = fmt.Sprintf("invalid header %q", k)
		}
	}
	if len(req.Events) == 0 {
		v["events"] = "select at least one event"
	}
	seen := map[string]bool{}
	events := req.Events[:0]
	for _, e := range req.Events {
		if !alert.ValidEvent(e) {
			v["events"] = fmt.Sprintf("unknown event %q", e)
			continue
		}
		if !seen[e] {
			seen[e] = true
			events = append(events, e)
		}
	}
	req.Events = events

	if req.ExpiryThresholds == nil {
		req.ExpiryThresholds = []int{30, 14, 7, 1}
	}
	if len(req.ExpiryThresholds) > 10 {
		v["expiry_thresholds"] = "at most 10 thresholds"
	}
	tseen := map[int]bool{}
	ts := []int{}
	for _, t := range req.ExpiryThresholds {
		if t < 0 || t > 3650 {
			v["expiry_thresholds"] = "thresholds must be between 0 and 3650 days"
			continue
		}
		if !tseen[t] {
			tseen[t] = true
			ts = append(ts, t)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(ts)))
	req.ExpiryThresholds = ts
	if seen[alert.EventCertExpiring] && len(ts) == 0 {
		v["expiry_thresholds"] = "required when subscribed to certificate.expiring"
	}

	switch req.FilterSource {
	case "", store.SourceMonitor, store.SourceAgent:
	default:
		v["filter_source"] = "must be empty, monitor or agent"
	}
	if err := validLabels(req.FilterLabels); err != nil {
		v["filter_labels"] = err.Error()
	}
	if len(req.FilterMatch) > 1000 {
		v["filter_match"] = "is too long"
	}
	if len(v) == 0 {
		return nil
	}
	return v
}

func validHeaderName(k string) bool {
	if k == "" || len(k) > 100 {
		return false
	}
	for _, r := range k {
		if !(r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func applyWebhook(w *store.Webhook, req *webhookRequest) {
	w.Name = req.Name
	w.URL = req.URL
	w.Format = req.Format
	w.Headers = req.Headers
	w.Enabled = req.Enabled == nil || *req.Enabled
	w.Events = req.Events
	w.ExpiryThresholds = req.ExpiryThresholds
	w.FilterSource = req.FilterSource
	w.FilterLabels = req.FilterLabels
	w.FilterMatch = strings.TrimSpace(req.FilterMatch)
	if req.Secret != nil {
		w.Secret = *req.Secret
	}
}

// redact hides secrets and header values (which often carry credentials)
// in list responses.
func redact(w store.Webhook) store.Webhook {
	if w.Secret != "" {
		w.Secret = "••••••••"
	}
	h := make(map[string]string, len(w.Headers))
	for k := range w.Headers {
		h[k] = "••••••••"
	}
	w.Headers = h
	return w
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request, _ *principal) {
	hooks, err := s.Store.ListWebhooks(r.Context(), false)
	if err != nil {
		s.internalError(w, "list webhooks", err)
		return
	}
	for i := range hooks {
		hooks[i] = redact(hooks[i])
	}
	writeJSON(w, http.StatusOK, hooks)
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	hook, err := s.Store.GetWebhook(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	if err != nil {
		s.internalError(w, "get webhook", err)
		return
	}
	writeJSON(w, http.StatusOK, hook)
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request, _ *principal) {
	var req webhookRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if v := validateWebhook(&req); v != nil {
		writeValidation(w, v)
		return
	}
	hook := &store.Webhook{}
	applyWebhook(hook, &req)
	if req.Secret == nil {
		hook.Secret = "whsec_" + token.New("")[:40]
	}
	created, err := s.Store.CreateWebhook(r.Context(), hook)
	if err != nil {
		s.internalError(w, "create webhook", err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req webhookRequest
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if v := validateWebhook(&req); v != nil {
		writeValidation(w, v)
		return
	}
	hook, err := s.Store.GetWebhook(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	if err != nil {
		s.internalError(w, "get webhook", err)
		return
	}
	applyWebhook(hook, &req)
	updated, err := s.Store.UpdateWebhook(r.Context(), hook)
	if err != nil {
		s.internalError(w, "update webhook", err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.Store.DeleteWebhook(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	if err != nil {
		s.internalError(w, "delete webhook", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestWebhook sends a test event synchronously so the user gets
// immediate feedback, and records it in the delivery log.
func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	hook, err := s.Store.GetWebhook(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	if err != nil {
		s.internalError(w, "get webhook", err)
		return
	}
	ev := s.Engine.TestEvent()
	payload, err := jsonMarshal(ev)
	if err != nil {
		s.internalError(w, "encode event", err)
		return
	}
	res := s.Dispatcher.Send(r.Context(), hook, ev.ID, ev.Type, payload)
	status, msg := store.DeliverySuccess, ""
	if res.Err != nil {
		status, msg = store.DeliveryFailed, res.Err.Error()
	}
	if did, err := s.Store.EnqueueDelivery(r.Context(), hook.ID, ev.ID, ev.Type, string(payload)); err == nil {
		_ = s.Store.CompleteDelivery(r.Context(), did, status, res.StatusCode, msg, nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == nil, "status_code": res.StatusCode, "error": msg})
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request, _ *principal) {
	var webhookID int64
	if v := r.URL.Query().Get("webhook_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid webhook_id")
			return
		}
		webhookID = id
	}
	limit, _ := pagination(r.URL.Query().Get("limit"), "", 100, 500)
	ds, err := s.Store.ListDeliveries(r.Context(), webhookID, limit)
	if err != nil {
		s.internalError(w, "list deliveries", err)
		return
	}
	for i := range ds {
		ds[i].Payload = ""
	}
	writeJSON(w, http.StatusOK, ds)
}

func (s *Server) handleGetDelivery(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDelivery(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "delivery not found")
		return
	}
	if err != nil {
		s.internalError(w, "get delivery", err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleRetryDelivery(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.Store.RetryDelivery(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "delivery not found or already pending")
		return
	}
	if err != nil {
		s.internalError(w, "retry delivery", err)
		return
	}
	s.Dispatcher.Wake()
	w.WriteHeader(http.StatusNoContent)
}
