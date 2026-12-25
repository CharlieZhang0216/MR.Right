package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const jwtTTL = 7 * 24 * time.Hour

func (s *Server) signJWT(username string) (string, error) {
	if len(s.jwtKey) < 32 {
		return "", errors.New("JWT signing key unavailable or too short")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   username,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(s.jwtKey)
}

func (s *Server) verifyJWT(tok string) (string, bool) {
	t, err := jwt.Parse(tok, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("bad signing method")
		}
		return s.jwtKey, nil
	})
	if err != nil || !t.Valid {
		return "", false
	}
	sub, _ := t.Claims.GetSubject()
	return sub, sub != ""
}

func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("mrright_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return r.URL.Query().Get("token") // SSE
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.verifyJWT(extractToken(r)); !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

// ---------- handlers ----------

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	initialized, err := bootstrapInitialized(r.Context(), s.pool)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "initialization status unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": initialized, "loggedIn": s.whoAmI(r) != ""})
}

type authQueryStore interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type authInitStore interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

func bootstrapInitialized(ctx context.Context, db authQueryStore) (bool, error) {
	var initialized bool
	err := db.QueryRow(ctx, `SELECT initialized OR EXISTS (SELECT 1 FROM users)
		FROM auth_bootstrap WHERE singleton = true`).Scan(&initialized)
	return initialized, err
}

var errAlreadyInitialized = errors.New("already initialized")

// createBootstrapAdmin consumes the global sentinel and inserts a user atomically.
// The row lock serializes all server instances; users remains a multi-user table.
func createBootstrapAdmin(ctx context.Context, db authInitStore, username, hash string, sign func(string) (string, error)) (string, error) {
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return "", fmt.Errorf("begin bootstrap: %w", err)
	}
	defer tx.Rollback(context.Background())

	var initialized bool
	if err := tx.QueryRow(ctx, `SELECT initialized FROM auth_bootstrap
		WHERE singleton = true FOR UPDATE`).Scan(&initialized); err != nil {
		return "", fmt.Errorf("lock bootstrap: %w", err)
	}
	if initialized {
		return "", errAlreadyInitialized
	}
	var hasUsers bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&hasUsers); err != nil {
		return "", fmt.Errorf("check users: %w", err)
	}
	if hasUsers {
		return "", errAlreadyInitialized
	}
	tag, err := tx.Exec(ctx, `UPDATE auth_bootstrap SET initialized = true
		WHERE singleton = true AND initialized = false`)
	if err != nil {
		return "", fmt.Errorf("consume bootstrap: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return "", errors.New("bootstrap sentinel was not consumed")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users(username, pass_hash) VALUES($1,$2)`, username, hash); err != nil {
		return "", fmt.Errorf("insert bootstrap user: %w", err)
	}
	tok, err := sign(username)
	if err != nil {
		return "", fmt.Errorf("sign bootstrap token: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit bootstrap: %w", err)
	}
	return tok, nil
}

func (s *Server) whoAmI(r *http.Request) string {
	u, _ := s.verifyJWT(extractToken(r))
	return u
}

// authInit 首次设置管理员密码(仅当 bootstrap 未消费且无用户时)。
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	s.authInitWithStore(w, r, s.pool)
}

func (s *Server) authInitWithStore(w http.ResponseWriter, r *http.Request, db authInitStore) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	if req.Username == "" {
		req.Username = "admin"
	}
	if len(req.Password) < 8 {
		writeErr(w, 400, "password must be at least 8 chars")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "hash failed")
		return
	}
	tok, err := createBootstrapAdmin(r.Context(), db, req.Username, string(hash), s.signJWT)
	if err != nil {
		if errors.Is(err, errAlreadyInitialized) {
			writeErr(w, http.StatusConflict, "already initialized")
		} else {
			writeErr(w, http.StatusInternalServerError, "initialization failed")
		}
		return
	}
	setTokenCookie(w, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	var hash string
	err := s.pool.QueryRow(r.Context(),
		`SELECT pass_hash FROM users WHERE username=$1`, req.Username).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		writeErr(w, 401, "invalid credentials")
		return
	}
	tok, err := s.signJWT(req.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token signing failed")
		return
	}
	setTokenCookie(w, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

func setTokenCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: "mrright_token", Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(jwtTTL.Seconds()),
	})
}

// ---------- LLM config ----------

func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	masked := map[string]any{
		"base_url":         s.setting(r.Context(), "llm.base_url", "https://api.deepseek.com/v1"),
		"model":            s.setting(r.Context(), "llm.model", "deepseek-chat"),
		"api_key":          mask(s.setting(r.Context(), "llm.api_key", "")),
		"enabled":          s.setting(r.Context(), "llm.api_key", "") != "",
		"reasoning_effort": s.setting(r.Context(), "llm.reasoning_effort", ""),
		"format":           s.setting(r.Context(), "llm.format", ""),
	}
	writeJSON(w, 200, masked)
}

func (s *Server) putLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BaseURL string `json:"base_url"`
		Model   string `json:"model"`
		APIKey  string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := context.Background()
	if req.BaseURL != "" {
		_ = s.setSetting(ctx, "llm.base_url", req.BaseURL)
	}
	if req.Model != "" {
		_ = s.setSetting(ctx, "llm.model", req.Model)
	}
	if req.APIKey != "" && !strings.HasPrefix(req.APIKey, "sk-masked") && req.APIKey != "****" {
		_ = s.setSetting(ctx, "llm.api_key", req.APIKey)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func mask(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:6] + "****" + s[len(s)-4:]
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
