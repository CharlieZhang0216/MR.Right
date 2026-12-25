package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// ★ P2-6: 多模型池的控制面接线。
//
// 两条容易踩的坑, 这里一并锁死:
//  1. **池必须缓存**。每次调用都 NewPool 会把熔断状态清零 —— 坏 profile 每次
//     都会被重新撞一遍, 熔断形同虚设。这里按配置指纹缓存, 配置一变才重建。
//  2. **计量按真实模型记**。failover 后实际服务的是备份模型, 若仍按 llm.model
//     记账, 成本与能力归因全错。
//
// 兼容: 没配任何 profile 时回落到既有 llm.* 单 provider 设置, 老部署零改动可用。

type poolCache struct {
	mu          sync.Mutex
	fingerprint string
	pool        *llm.Pool
}

var llmPoolCache poolCache

// loadLLMProfiles 读取启用中的 profile(链序)。
func (s *Server) loadLLMProfiles(ctx context.Context) []llm.Profile {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, base_url, api_key, model, priority, enabled, reasoning_effort, format
		FROM llm_profiles WHERE enabled ORDER BY priority, created_at`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []llm.Profile
	for rows.Next() {
		var p llm.Profile
		var priority int
		if err := rows.Scan(&p.ID, &p.Name, &p.BaseURL, &p.APIKey, &p.Model, &priority, &p.Enabled, &p.ReasoningEffort, &p.Format); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// profilesFingerprint 是配置指纹: 任何影响调用行为的字段变了就重建池。
// 用哈希而非明文拼接, 避免密钥出现在任何日志/错误里。
func profilesFingerprint(ps []llm.Profile) string {
	h := sha256.New()
	for _, p := range ps {
		h.Write([]byte(p.ID + "\x00" + p.BaseURL + "\x00" + p.APIKey + "\x00" + p.Model + "\x00" + p.ReasoningEffort + "\x00" + p.Format + "\x01"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// llmPool 返回带熔断状态的池。没有任何 profile 时回落单 provider 设置。
func (s *Server) llmPool(ctx context.Context) (*llm.Pool, error) {
	ps := s.loadLLMProfiles(ctx)
	if len(ps) == 0 {
		key := s.setting(ctx, "llm.api_key", "")
		if key == "" {
			return nil, errLLMNotConfigured
		}
		ps = []llm.Profile{{
			ID: "default", Name: "default",
			BaseURL:         s.setting(ctx, "llm.base_url", "https://api.deepseek.com/v1"),
			APIKey:          key,
			Model:           s.setting(ctx, "llm.model", "deepseek-chat"),
			Enabled:         true,
			ReasoningEffort: s.setting(ctx, "llm.reasoning_effort", ""),
			Format:          s.setting(ctx, "llm.format", ""),
		}}
	}
	fp := profilesFingerprint(ps)
	llmPoolCache.mu.Lock()
	defer llmPoolCache.mu.Unlock()
	if llmPoolCache.pool != nil && llmPoolCache.fingerprint == fp {
		return llmPoolCache.pool, nil
	}
	llmPoolCache.pool = llm.NewPool(ps, llm.PoolOptions{})
	llmPoolCache.fingerprint = fp
	return llmPoolCache.pool, nil
}

// invalidateLLMPool 在配置变更后丢弃缓存(下次调用重建)。
func invalidateLLMPool() {
	llmPoolCache.mu.Lock()
	defer llmPoolCache.mu.Unlock()
	llmPoolCache.pool = nil
	llmPoolCache.fingerprint = ""
}

// ---------- CRUD ----------

// listLLMProfiles: 密钥一律掩码; 附带进程内健康快照。
func (s *Server) listLLMProfiles(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, base_url, api_key, model, priority, enabled, created_at, reasoning_effort, format
		FROM llm_profiles ORDER BY priority, created_at`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type item struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		BaseURL         string `json:"base_url"`
		APIKey          string `json:"api_key"`
		Model           string `json:"model"`
		Priority        int    `json:"priority"`
		Enabled         bool   `json:"enabled"`
		CreatedAt       string `json:"created_at"`
		ReasoningEffort string `json:"reasoning_effort"`
		Format          string `json:"format"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		var key string
		var ts time.Time
		if err := rows.Scan(&it.ID, &it.Name, &it.BaseURL, &key, &it.Model, &it.Priority, &it.Enabled, &ts, &it.ReasoningEffort, &it.Format); err != nil {
			continue
		}
		it.APIKey = mask(key)
		it.CreatedAt = ts.Format(time.RFC3339)
		out = append(out, it)
	}
	// 健康快照来自缓存中的池(未建池时为空, 不伪造"健康")。
	llmPoolCache.mu.Lock()
	var health []llm.ProfileHealth
	if llmPoolCache.pool != nil {
		health = llmPoolCache.pool.OrderedHealth()
	}
	llmPoolCache.mu.Unlock()
	if health == nil {
		health = []llm.ProfileHealth{}
	}
	writeJSON(w, 200, map[string]any{"items": out, "health": health})
}

type llmProfileReq struct {
	Name            string  `json:"name"`
	BaseURL         string  `json:"base_url"`
	APIKey          string  `json:"api_key"`
	Model           string  `json:"model"`
	Priority        *int    `json:"priority"`
	Enabled         *bool   `json:"enabled"`
	ReasoningEffort *string `json:"reasoning_effort"` // nil=不修改; ""=显式清除(用 provider 默认)
	Format          *string `json:"format"`           // nil=不修改; ""=显式清除(回到 openai 缺省)
}

// validReasoningEffort: 档位白名单。空串合法(=不发送字段, provider 默认)。
// 不认识的值必须拒绝 —— 静默透传会让 provider 400, 且用户无从知道写错了。
func validReasoningEffort(v string) bool {
	switch v {
	case "", "low", "high", "max":
		return true
	}
	return false
}

// validLLMFormat: 协议白名单。空串合法(=openai 缺省, 零回归)。
// 不认识的值必须拒绝 —— 静默透传会让请求打到错误端点且用户无从知道。
func validLLMFormat(v string) bool {
	switch v {
	case "", "openai", "anthropic":
		return true
	}
	return false
}

// isMaskedKey 判断前端回传的是掩码占位而非真密钥。
// 保存时若原样回传掩码, 必须保留库里旧值 —— 否则一次"只改名字"就把密钥擦成 ****。
func isMaskedKey(k string) bool {
	return k == "" || k == "****" || strings.Contains(k, "****")
}

func (s *Server) createLLMProfile(w http.ResponseWriter, r *http.Request) {
	req, err := decode[llmProfileReq](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	if strings.TrimSpace(req.BaseURL) == "" || strings.TrimSpace(req.Model) == "" {
		writeErr(w, 400, "base_url and model are required")
		return
	}
	if isMaskedKey(req.APIKey) {
		writeErr(w, 400, "api_key is required for a new profile")
		return
	}
	effort := ""
	if req.ReasoningEffort != nil {
		if !validReasoningEffort(*req.ReasoningEffort) {
			writeErr(w, 400, "reasoning_effort must be '', 'low', 'high' or 'max'")
			return
		}
		effort = *req.ReasoningEffort
	}
	format := ""
	if req.Format != nil {
		if !validLLMFormat(*req.Format) {
			writeErr(w, 400, "format must be '', 'openai' or 'anthropic'")
			return
		}
		format = *req.Format
	}
	prio, enabled := 100, true
	if req.Priority != nil {
		prio = *req.Priority
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.Model
	}
	var id string
	if err := s.pool.QueryRow(r.Context(), `
		INSERT INTO llm_profiles(name, base_url, api_key, model, priority, enabled, reasoning_effort, format)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		name, strings.TrimSpace(req.BaseURL), req.APIKey, strings.TrimSpace(req.Model), prio, enabled, effort, format).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	invalidateLLMPool()
	s.logActivity(r.Context(), "", "", "system", map[string]any{"msg": "llm profile added", "profile_id": id, "model": req.Model})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) updateLLMProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[llmProfileReq](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	var name, baseURL, key, model, effort, format string
	var prio int
	var enabled bool
	if err := s.pool.QueryRow(ctx, `
		SELECT name, base_url, api_key, model, priority, enabled, reasoning_effort, format FROM llm_profiles WHERE id=$1`, id).
		Scan(&name, &baseURL, &key, &model, &prio, &enabled, &effort, &format); err != nil {
		writeErr(w, 404, "profile not found")
		return
	}
	if req.Name != "" {
		name = strings.TrimSpace(req.Name)
	}
	if req.BaseURL != "" {
		baseURL = strings.TrimSpace(req.BaseURL)
	}
	if req.Model != "" {
		model = strings.TrimSpace(req.Model)
	}
	// ★ 掩码回传不覆盖真实密钥。
	if !isMaskedKey(req.APIKey) {
		key = req.APIKey
	}
	if req.Priority != nil {
		prio = *req.Priority
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.ReasoningEffort != nil {
		if !validReasoningEffort(*req.ReasoningEffort) {
			writeErr(w, 400, "reasoning_effort must be '', 'low', 'high' or 'max'")
			return
		}
		effort = *req.ReasoningEffort
	}
	if req.Format != nil {
		if !validLLMFormat(*req.Format) {
			writeErr(w, 400, "format must be '', 'openai' or 'anthropic'")
			return
		}
		format = *req.Format
	}
	if baseURL == "" || model == "" {
		writeErr(w, 400, "base_url and model must not be empty")
		return
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE llm_profiles SET name=$2, base_url=$3, api_key=$4, model=$5, priority=$6, enabled=$7, reasoning_effort=$8, format=$9, updated_at=now()
		WHERE id=$1`, id, name, baseURL, key, model, prio, enabled, effort, format); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	invalidateLLMPool()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) deleteLLMProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM llm_profiles WHERE id=$1`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "profile not found")
		return
	}
	invalidateLLMPool()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// llmPoolHealth: 只读健康快照, 供控制台展示熔断状态。
func (s *Server) llmPoolHealth(w http.ResponseWriter, r *http.Request) {
	if _, err := s.llmPool(r.Context()); err != nil {
		writeJSON(w, 200, map[string]any{"configured": false, "health": []llm.ProfileHealth{}, "error": err.Error()})
		return
	}
	llmPoolCache.mu.Lock()
	h := llmPoolCache.pool.OrderedHealth()
	llmPoolCache.mu.Unlock()
	writeJSON(w, 200, map[string]any{"configured": true, "health": h})
}
