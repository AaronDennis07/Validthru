package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/AaronDennis07/Validthru/internal/store"
	"github.com/AaronDennis07/Validthru/internal/token"
)

const sessionCookie = "validthru_session"

// principal is the authenticated caller.
type principal struct {
	User        *store.User     // set for session auth
	Token       *store.APIToken // set for API token auth
	SessionHash string
}

func (p *principal) userID() int64 {
	if p.User != nil {
		return p.User.ID
	}
	return 0
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) authenticate(r *http.Request) (*principal, error) {
	if tok := bearer(r); tok != "" {
		if !strings.HasPrefix(tok, token.PrefixAPI) {
			return nil, errUnauthorized
		}
		t, err := s.Store.AuthenticateAPIToken(r.Context(), token.Hash(tok))
		if err != nil {
			return nil, errUnauthorized
		}
		return &principal{Token: t}, nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, errUnauthorized
	}
	h := token.Hash(c.Value)
	u, err := s.Store.SessionUser(r.Context(), h)
	if err != nil {
		return nil, errUnauthorized
	}
	return &principal{User: u, SessionHash: h}, nil
}

var errUnauthorized = errors.New("unauthorized")

func (s *Server) requireAuth(h func(http.ResponseWriter, *http.Request, *principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		h(w, r, p)
	})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) error {
	tok := token.New(token.PrefixSession)
	if err := s.Store.CreateSession(r.Context(), token.Hash(tok), u.ID, s.Cfg.SessionTTL); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(s.Cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.Cfg.CookiesSecure(),
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.Cfg.CookiesSecure(), SameSite: http.SameSiteLaxMode})
}

// HashPassword bcrypt-hashes a password.
func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}

func validateCredentials(username, password string) validationError {
	v := validationError{}
	if l := utf8.RuneCountInString(username); l < 1 || l > 64 || strings.TrimSpace(username) != username {
		v["username"] = "must be 1-64 characters without leading/trailing spaces"
	}
	if len(password) < 8 {
		v["password"] = "must be at least 8 characters"
	} else if len(password) > 72 {
		v["password"] = "must be at most 72 bytes"
	}
	if len(v) == 0 {
		return nil
	}
	return v
}

// EnsureBootstrapAdmin creates the initial admin from configuration if
// there are no users yet.
func (s *Server) EnsureBootstrapAdmin(ctx context.Context) error {
	if s.Cfg.AdminPassword == "" {
		return nil
	}
	if v := validateCredentials(s.Cfg.AdminUsername, s.Cfg.AdminPassword); v != nil {
		return v
	}
	hash, err := HashPassword(s.Cfg.AdminPassword)
	if err != nil {
		return err
	}
	_, err = s.Store.CreateFirstUser(ctx, s.Cfg.AdminUsername, hash)
	if errors.Is(err, store.ErrConflict) {
		return nil
	}
	if err == nil {
		s.Log.Info("created bootstrap admin user", "username", s.Cfg.AdminUsername)
	}
	return err
}

// --- handlers --------------------------------------------------------------

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	resp := map[string]any{"setup_required": n == 0, "authenticated": false}
	if p, err := s.authenticate(r); err == nil && p.User != nil {
		resp["authenticated"] = true
		resp["user"] = p.User
	}
	writeJSON(w, http.StatusOK, resp)
}

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	u, err := s.Store.CreateFirstUser(r.Context(), req.Username, hash)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "setup has already been completed")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create user")
		return
	}
	s.Log.Info("initial setup completed", "username", u.Username, "ip", s.clientIP(r))
	if err := s.startSession(w, r, u); err != nil {
		writeError(w, http.StatusInternalServerError, "could not start session")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

// dummyHash equalises timing between unknown users and wrong passwords.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("validthru-timing-equaliser"), 12)

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.loginLimiter.allow(ip) {
		w.Header().Set("Retry-After", "300")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	var req credentials
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	u, err := s.Store.UserByUsername(r.Context(), req.Username)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(req.Password))
		s.Log.Warn("failed login", "username", req.Username, "ip", ip)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		s.Log.Warn("failed login", "username", req.Username, "ip", ip)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.loginLimiter.reset(ip)
	if err := s.startSession(w, r, u); err != nil {
		writeError(w, http.StatusInternalServerError, "could not start session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = s.Store.DeleteSession(r.Context(), token.Hash(c.Value))
	}
	s.clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, p *principal) {
	if p.User != nil {
		writeJSON(w, http.StatusOK, map[string]any{"user": p.User})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": p.Token})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, p *principal) {
	if p.User == nil {
		writeError(w, http.StatusForbidden, "password changes require a dashboard session")
		return
	}
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decodeBody(w, r, &req, maxJSONBody) {
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(p.User.PasswordHash), []byte(req.Current)) != nil {
		writeValidation(w, validationError{"current_password": "is incorrect"})
		return
	}
	if v := validateCredentials(p.User.Username, req.New); v != nil {
		writeValidation(w, validationError{"new_password": v["password"]})
		return
	}
	hash, err := HashPassword(req.New)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	if err := s.Store.UpdateUserPassword(r.Context(), p.User.ID, hash, p.SessionHash); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update password")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- rate limiting ---------------------------------------------------------

// rateLimiter is a fixed-window failure counter per key.
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string]*window
}

type window struct {
	start time.Time
	count int
}

func newRateLimiter(limit int, w time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: w, hits: map[string]*window{}}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h, ok := l.hits[key]
	if !ok || now.Sub(h.start) > l.window {
		l.hits[key] = &window{start: now, count: 1}
		return true
	}
	h.count++
	return h.count <= l.limit
}

func (l *rateLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

func (l *rateLimiter) cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for k, h := range l.hits {
		if now.Sub(h.start) > l.window {
			delete(l.hits, k)
		}
	}
}
