package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const jwtTTL = 7 * 24 * time.Hour

func (s *Server) signJWT(username string) (string, error) {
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
	var n int
	_ = s.pool.QueryRow(r.Context(), `SELECT count(*) FROM users`).Scan(&n)
	writeJSON(w, 200, map[string]any{"initialized": n > 0, "loggedIn": s.whoAmI(r) != ""})
}

func (s *Server) whoAmI(r *http.Request) string {
	u, _ := s.verifyJWT(extractToken(r))
	return u
}

// authInit 首次设置管理员密码(仅当无用户时)。
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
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
	var n int
	_ = s.pool.QueryRow(r.Context(), `SELECT count(*) FROM users`).Scan(&n)
	if n > 0 {
		writeErr(w, 409, "already initialized")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "hash failed")
		return
	}
	// 主键唯一约束兜底: 并发下只会有一个成功
	_, err = s.pool.Exec(r.Context(),
		`INSERT INTO users(username, pass_hash) VALUES($1,$2)`, req.Username, string(hash))
	if err != nil {
		writeErr(w, 409, "already initialized")
		return
	}
	tok, _ := s.signJWT(req.Username)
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
	tok, _ := s.signJWT(req.Username)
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
		"base_url": s.setting(r.Context(), "llm.base_url", "https://api.deepseek.com/v1"),
		"model":    s.setting(r.Context(), "llm.model", "deepseek-chat"),
		"api_key":  mask(s.setting(r.Context(), "llm.api_key", "")),
		"enabled":  s.setting(r.Context(), "llm.api_key", "") != "",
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
