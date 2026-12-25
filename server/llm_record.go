package server

// llm_record.go —— LLM Recording + cached_tokens 记账(借鉴 ARTEX Recording)。
// 全对话留痕让「模型为什么这么判」可审; cached_tokens 单独记账让成本归因
// 不失真(缓存命中成本约常规 1/10)。
// 信任边界:
//   1. 留痕入库前脱敏 —— provider API key 与任务凭据不得明文落库;
//   2. 超长截断(显式标注), 不撑爆 DB;
//   3. 留痕失败只记日志, 不阻塞 LLM 主链路(可观测性不是单点);
//   4. API 按任务隔离。

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// recordLLMCall: 落库一条对话留痕。system/messages/response 截断+脱敏。
// messages 序列化为 JSON 数组文本(与 runner 上报形状一致)。
func (s *Server) recordLLMCall(ctx context.Context, taskID, role, model, system string, msgs []llm.Message, response string, u llm.Usage) {
	if ctx == nil {
		ctx = context.Background()
	}
	msgsB, _ := json.Marshal(msgs)
	sys := s.redactForRecord(ctx, taskID, truncateRecord(system))
	mj := s.redactForRecord(ctx, taskID, truncateRecord(string(msgsB)))
	resp := s.redactForRecord(ctx, taskID, truncateRecord(response))
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO llm_messages(task_id, role, model, system_prompt, messages, response,
		  prompt_tokens, completion_tokens, cached_tokens)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		taskID, role, model, sys, mj, resp, u.PromptTokens, u.CompletionTokens, u.CachedTokens); err != nil {
		log.Printf("[llm-record] insert: %v", err)
	}
}

// truncateRecord: 留痕截断上限 60000 字符, 截断显式标注(审计要知道内容不全)。
func truncateRecord(s string) string {
	const cap = 60000
	r := []rune(s)
	if len(r) <= cap {
		return s
	}
	return string(r[:cap]) + "…[truncated]"
}

// llmKeyShapeRe: provider key 常见形态(sk- 前缀)。留痕里出现即打码 ——
// 即使该 key 不在当前配置中(历史 key/错误回显), 也不得明文落库。
var llmKeyShapeRe = regexp.MustCompile(`sk-[A-Za-z0-9_\-]{6,}`)

// redactForRecord: 留痕脱敏 —— provider key(全部 profile + 旧单 provider 设置)
// 与任务凭据秘密段 + 通用 password 模式。与报告脱敏同一套正则, 不另起炉灶。
func (s *Server) redactForRecord(ctx context.Context, taskID, text string) string {
	if text == "" {
		return text
	}
	out := text
	for _, p := range s.loadLLMProfiles(ctx) {
		if len(p.APIKey) >= 6 {
			out = strings.ReplaceAll(out, p.APIKey, "******")
		}
	}
	if k := s.setting(ctx, "llm.api_key", ""); len(k) >= 6 {
		out = strings.ReplaceAll(out, k, "******")
	}
	if taskID != "" {
		if rows, err := s.pool.Query(ctx, `SELECT value FROM assets WHERE task_id=$1 AND kind='credential'`, taskID); err == nil {
			for rows.Next() {
				var v string
				if rows.Scan(&v) == nil {
					if sec := credentialSecret(v); len(sec) >= 4 {
						out = strings.ReplaceAll(out, sec, "******")
					}
				}
			}
			rows.Close()
		}
	}
	out = redactResetPhraseRe.ReplaceAllString(out, "${1}******")
	out = redactPasswordPatternRe.ReplaceAllString(out, "${1}******")
	return llmKeyShapeRe.ReplaceAllString(out, "sk-******")
}

// listLLMMessages: GET /api/tasks/{id}/llm-messages —— 本任务对话留痕(新→旧)。
func (s *Server) listLLMMessages(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, role, model, system_prompt, messages, response,
		  prompt_tokens, completion_tokens, cached_tokens, created_at
		FROM llm_messages WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT 200`, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var role, model, sys, msgs, resp string
		var pt, ct, cached int
		var created any
		if err := rows.Scan(&id, &role, &model, &sys, &msgs, &resp, &pt, &ct, &cached, &created); err != nil {
			continue
		}
		items = append(items, map[string]any{
			"id": id, "role": role, "model": model,
			"system_prompt": sys, "messages": msgs, "response": resp,
			"prompt_tokens": pt, "completion_tokens": ct, "cached_tokens": cached,
			"created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}