package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// Routes 组装全部路由。/api/internal/* 用内部 token(注入 runner/egress), 其余走 JWT。
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// auth (免鉴权)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)

	// 构建元信息(免鉴权): 前端"关于"与运维探测用。单一事实来源见 internal/version。
	mux.HandleFunc("GET /api/version", s.versionInfo)

	// Runner APIs and trusted traffic ingestion have disjoint credentials.
	internal := func(h http.HandlerFunc) http.HandlerFunc {
		return requireInternalToken(s.cfg.InternalToken, h)
	}
	mux.HandleFunc("POST /api/internal/claim", internal(s.internalClaim))
	mux.HandleFunc("GET /api/internal/rules", internal(s.internalRules))
	mux.HandleFunc("GET /api/internal/scopes", internal(s.internalScopes))
	mux.HandleFunc("POST /api/internal/precheck", internal(s.internalPrecheck))
	mux.HandleFunc("POST /api/internal/approval", internal(s.internalApprovalWait))
	mux.HandleFunc("POST /api/internal/step", internal(s.internalStep))
	mux.HandleFunc("POST /api/internal/writeback", internal(s.internalWriteback))
	mux.HandleFunc("POST /api/internal/finish", internal(s.internalFinish))
	mux.HandleFunc("POST /api/internal/traffic", requireInternalToken(s.cfg.EgressToken, s.internalTraffic))
	mux.HandleFunc("POST /api/internal/llm", internal(s.internalLLM))
	// ★ 证据存证(#196): 沙箱 --rm 即焚, 截图经此持久化到控制面。
	mux.HandleFunc("POST /api/internal/artifact", internal(s.internalArtifact))
	// ★ P1 worker 过程级 trace 共享(只读, task 由 intent 推导, 不跨任务)
	mux.HandleFunc("POST /api/internal/traces", internal(s.internalTraces))
	// Operator Handoff: worker 提问(立即返回) + 长轮询取答案
	mux.HandleFunc("POST /api/internal/ask", internal(s.internalAsk))
	mux.HandleFunc("POST /api/internal/ask/wait", internal(s.internalAskWait))

	// 业务 API (JWT)
	mux.HandleFunc("GET /api/tasks", s.requireAuth(s.listTasks))
	mux.HandleFunc("POST /api/tasks", s.requireAuth(s.createTask))
	// ★ 意图润色: 自然语言 → 规范化任务草案(只读建议, 不建任务不代答授权)
	mux.HandleFunc("POST /api/tasks/polish", s.requireAuth(s.polishTask))
	mux.HandleFunc("GET /api/tasks/{id}", s.requireAuth(s.getTask))
	mux.HandleFunc("POST /api/tasks/{id}/control", s.requireAuth(s.controlTask))
	mux.HandleFunc("DELETE /api/tasks/{id}", s.requireAuth(s.deleteTask))
	// ★ #201 归档: 软标记隔离演示/测试任务, 数据与审计链保留
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.requireAuth(s.archiveTask))
	mux.HandleFunc("GET /api/tasks/{id}/activity", s.requireAuth(s.taskActivity))
	mux.HandleFunc("GET /api/tasks/{id}/traces", s.requireAuth(s.taskTraces))
	mux.HandleFunc("GET /api/tasks/{id}/facts", s.requireAuth(s.taskFactsAPI))
	mux.HandleFunc("GET /api/tasks/{id}/dispositions", s.requireAuth(s.taskDispositionsAPI))
	mux.HandleFunc("GET /api/tasks/{id}/assets", s.requireAuth(s.taskAssets))
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}", s.requireAuth(s.taskArtifact))
	mux.HandleFunc("GET /api/tasks/{id}/findings", s.requireAuth(s.taskFindings))
	mux.HandleFunc("GET /api/tasks/{id}/graph", s.requireAuth(s.taskGraph))
	mux.HandleFunc("GET /api/tasks/{id}/report", s.requireAuth(s.exportReport))
	mux.HandleFunc("GET /api/tasks/{id}/model", s.requireAuth(s.getAppModel))
	mux.HandleFunc("GET /api/tasks/{id}/plan", s.requireAuth(s.getTestPlan))
	mux.HandleFunc("GET /api/reports/overview", s.requireAuth(s.exportOverview))
	mux.HandleFunc("GET /api/findings", s.requireAuth(s.listFindings))
	mux.HandleFunc("PATCH /api/findings/{id}", s.requireAuth(s.patchFinding))
	// ★ P1-4: 证据角色化绑定 + 重测跟踪(重测不做裁决, 判定权留给人)
	mux.HandleFunc("POST /api/findings/{id}/evidence", s.requireAuth(s.bindFindingEvidence))
	mux.HandleFunc("DELETE /api/findings/{id}/evidence/{traffic_id}", s.requireAuth(s.unbindFindingEvidence))
	mux.HandleFunc("POST /api/findings/{id}/retest", s.requireAuth(s.retestFinding))
	// ★ Skeptic 确定性对照验证: 机器裁决只写 skeptic_* 列, 人工 status 不动
	mux.HandleFunc("POST /api/findings/{id}/skeptic", s.requireAuth(s.skepticVerify))
	mux.HandleFunc("GET /api/findings/{id}/skeptic", s.requireAuth(s.skepticHistory))
	// ★ 哈希链审计账本: 裁决类事件可核验(篡改/截断/重写检出)
	mux.HandleFunc("GET /api/audit/verify", s.requireAuth(s.auditVerify))
	mux.HandleFunc("GET /api/audit/head", s.requireAuth(s.auditHead))
	mux.HandleFunc("GET /api/approvals", s.requireAuth(s.listApprovals))
	mux.HandleFunc("POST /api/approvals/{id}/decision", s.requireAuth(s.decideApproval))
	// Operator Handoff: 问答队列与回答(自由文本, 区别于审批的批/拒)
	mux.HandleFunc("GET /api/questions", s.requireAuth(s.listQuestions))
	mux.HandleFunc("POST /api/questions/{id}/answer", s.requireAuth(s.answerQuestion))
	// Chat steering: 操作员引导(建议非授权, 消费留痕)
	mux.HandleFunc("POST /api/tasks/{id}/hints", s.requireAuth(s.createHint))
	mux.HandleFunc("GET /api/tasks/{id}/hints", s.requireAuth(s.listHints))
	// LLM Recording: 全对话留痕(截断+脱敏后), 按任务隔离
	mux.HandleFunc("GET /api/tasks/{id}/llm-messages", s.requireAuth(s.listLLMMessages))
	// ★ MCP(#197): 工具发现只读; 调用过 guard 裁决(deny 拦/approve 审批)。
	mux.HandleFunc("GET /api/mcp/tools", s.requireAuth(s.mcpTools))
	mux.HandleFunc("POST /api/mcp/call", s.requireAuth(s.mcpCall))
	// SKILL.md 技能库: 可复用方法论(建议非授权), builtin 不可删可停用
	mux.HandleFunc("GET /api/skills", s.requireAuth(s.listSkills))
	mux.HandleFunc("POST /api/skills", s.requireAuth(s.createSkill))
	mux.HandleFunc("POST /api/skills/{id}/toggle", s.requireAuth(s.toggleSkill))
	mux.HandleFunc("DELETE /api/skills/{id}", s.requireAuth(s.deleteSkill))
	mux.HandleFunc("GET /api/rules", s.requireAuth(s.listRules))
	mux.HandleFunc("POST /api/rules/{id}/toggle", s.requireAuth(s.toggleRule))
	mux.HandleFunc("GET /api/traffic", s.requireAuth(s.listTraffic))
	mux.HandleFunc("GET /api/traffic/{id}", s.requireAuth(s.trafficDetail))
	mux.HandleFunc("GET /api/llm", s.requireAuth(s.getLLM))
	mux.HandleFunc("PUT /api/llm", s.requireAuth(s.putLLM))
	// ★ P2-6: 多模型池(链序 failover + 硬失败熔断)
	mux.HandleFunc("GET /api/llm/profiles", s.requireAuth(s.listLLMProfiles))
	mux.HandleFunc("POST /api/llm/profiles", s.requireAuth(s.createLLMProfile))
	mux.HandleFunc("PATCH /api/llm/profiles/{id}", s.requireAuth(s.updateLLMProfile))
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.requireAuth(s.deleteLLMProfile))
	mux.HandleFunc("GET /api/llm/health", s.requireAuth(s.llmPoolHealth))
	// ★ P2-7: 六渠道通知推送
	mux.HandleFunc("GET /api/notify/channels", s.requireAuth(s.listNotifyChannels))
	mux.HandleFunc("POST /api/notify/channels", s.requireAuth(s.createNotifyChannel))
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.requireAuth(s.updateNotifyChannel))
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.requireAuth(s.deleteNotifyChannel))
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.requireAuth(s.testNotifyChannel))
	mux.HandleFunc("GET /api/notify/deliveries", s.requireAuth(s.listNotifyDeliveries))
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.requireAuth(s.retryNotifyDelivery))
	mux.HandleFunc("GET /api/settings", s.requireAuth(s.getSettings))
	mux.HandleFunc("PUT /api/settings", s.requireAuth(s.putSettings))
	mux.HandleFunc("GET /api/stream/{id}", s.requireAuth(s.streamTask))
	mux.HandleFunc("GET /api/stats", s.requireAuth(s.stats))
	mux.HandleFunc("GET /api/metrics", s.requireAuth(s.metrics))

	// 静态前端
	// ★ 缓存策略: 前端文件无内容哈希文件名, 一律 no-store —— no-cache 仍允许
	//   浏览器启发式缓存/复用旧副本, 发版后客户看到旧 UI(2026-12-26 实测:
	//   归档后列表不刷新, 根因是浏览器复用旧 index.html)。no-store 强制每次
	//   取新; 单文件前端体积小, 带宽代价可忽略。
	webDir := "web"
	if _, err := os.Stat(filepath.Join(webDir, "index.html")); err == nil {
		mux.Handle("/", noCacheHeaders(http.FileServer(http.FS(dirFS(webDir)))))
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte("Mr.Right control plane. web/index.html not found (run from repo root)."))
		})
	}
	return logMiddleware(mux)
}

func noCacheHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func dirFS(dir string) fs.FS { return os.DirFS(dir) }

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/stream" || len(r.URL.Path) > 10 && r.URL.Path[:11] == "/api/stream" {
			next.ServeHTTP(w, r) // SSE 不记访问日志
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decode[T any](r *http.Request) (T, error) {
	var v T
	err := json.NewDecoder(r.Body).Decode(&v)
	return v, err
}
