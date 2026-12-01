package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/token"
)

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, _ *principal) {
	st, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.internalError(w, "get settings", err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, _ *principal) {
	var st store.Settings
	if !decodeBody(w, r, &st, maxJSONBody) {
		return
	}
	v := validationError{}
	if st.WarningDays < 1 || st.WarningDays > 3650 {
		v["warning_days"] = "must be between 1 and 3650"
	}
	if st.CriticalDays < 1 || st.CriticalDays > 3650 {
		v["critical_days"] = "must be between 1 and 3650"
	}
	if st.CriticalDays >= st.WarningDays {
		v["critical_days"] = "must be smaller than warning_days"
	}
	if len(v) > 0 {
		writeValidation(w, v)
		return
	}
	if err := s.Store.SaveSettings(r.Context(), st); err != nil {
		s.internalError(w, "save settings", err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, _ *principal) {
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, "list users", err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, _ *principal) {
	var req credentials
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if v := validateCredentials(req.Username, req.Password); v != nil {
		writeValidation(w, v)
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		s.internalError(w, "hash password", err)
		return
	}
	u, err := s.Store.CreateUser(r.Context(), req.Username, hash)
	if errors.Is(err, store.ErrConflict) {
		writeValidation(w, validationError{"username": "is already taken"})
		return
	}
	if err != nil {
		s.internalError(w, "create user", err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if id == p.userID() {
		writeError(w, http.StatusConflict, "you cannot delete your own account")
		return
	}
	err := s.Store.DeleteUser(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "user not found")
	case errors.Is(err, store.ErrLastUser):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		s.internalError(w, "delete user", err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, _ *principal) {
	ts, err := s.Store.ListAPITokens(r.Context())
	if err != nil {
		s.internalError(w, "list tokens", err)
		return
	}
	if ts == nil {
		ts = []store.APIToken{}
	}
	writeJSON(w, http.StatusOK, ts)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, p *principal) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if l := utf8.RuneCountInString(req.Name); l < 1 || l > 100 {
		writeValidation(w, validationError{"name": "must be 1-100 characters"})
		return
	}
	tok := token.New(token.PrefixAPI)
	t, err := s.Store.CreateAPIToken(r.Context(), req.Name, token.Hash(tok), token.Display(tok), p.userID())
	if err != nil {
		s.internalError(w, "create token", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "api_token": t})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request, _ *principal) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.Store.DeleteAPIToken(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	if err != nil {
		s.internalError(w, "delete token", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
