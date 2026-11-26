package server

import (
	"context"
	"encoding/json"
	"net/http"
)

// ★ 通用设置 API(键白名单制, 防任意键读写)。
// approval.memory: rule(默认) = 同任务同规则首批准后自动放行; off = 逐条人工审批。
// 严格客户/合规场景可关 off(ADR-008 的可配置边界)。

var settingsWhitelist = map[string]string{
	"approval.memory": "rule", // 默认值
	// guard.hard_destruction: 批量/不可逆销毁类请求的处置强度。
	//   deny(默认) = 硬底线, 任务级授权与预授权都不能降级, 控制台不可停用;
	//   approve    = 降为逐条人工审批(客户自有靶场、明确要做删除测试时的逃生口)。
	// 单对象删除始终至少 approve, 本设置不影响它。
	"guard.hard_destruction": "deny",
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := map[string]string{}
	for k, def := range settingsWhitelist {
		out[k] = s.setting(ctx, k, def)
	}
	writeJSON(w, 200, out)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := context.Background()
	updated := []string{}
	for k, v := range req {
		if _, ok := settingsWhitelist[k]; !ok {
			writeErr(w, 400, "unknown setting: "+k)
			return
		}
		if k == "approval.memory" && v != "rule" && v != "off" {
			writeErr(w, 400, "approval.memory must be 'rule' or 'off'")
			return
		}
		if k == "guard.hard_destruction" && v != "deny" && v != "approve" {
			writeErr(w, 400, "guard.hard_destruction must be 'deny' or 'approve'")
			return
		}
		if err := s.setSetting(ctx, k, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		updated = append(updated, k)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "updated": updated})
}

// approvalMemoryOn: 审批记忆是否启用(供 internalApprovalWait 查询)。
func (s *Server) approvalMemoryOn(ctx context.Context) bool {
	return s.setting(ctx, "approval.memory", "rule") == "rule"
}

// hardDestructionDenied: 批量/不可逆销毁是否维持硬底线 deny。
// 未知取值 fail-closed 到 deny —— 设置被写坏不能让破坏性请求放行。
func (s *Server) hardDestructionDenied(ctx context.Context) bool {
	return s.setting(ctx, "guard.hard_destruction", "deny") != "approve"
}
