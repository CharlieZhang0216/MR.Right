package server

// skills.go —— SKILL.md 技能系统(#195, 借鉴 ARTEX Skills)。
// 可复用测试方法论: Markdown + front matter(name/triggers/phases/boundaries),
// 按任务 objective 关键词匹配注入 planner situation。
// 信任边界:
//  1. 技能是「方法论建议」不是「授权」—— 注入文本自带 no-scope-expansion 声明;
//  2. builtin 技能不可删(平台底线方法论), 可停用;
//  3. 匹配只看关键词, 与靶机类型无关(通用, 不特化);
//  4. 注入有界(最多 3 条, 每条正文截断), 不撑爆 prompt。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// skillRow: 技能行(DB 形状)。Triggers/Phases 以 JSON 数组文本存储。
type skillRow struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Triggers    []string `json:"triggers"`
	Phases      []string `json:"phases"`
	Boundaries  string   `json:"boundaries"`
	Body        string   `json:"body"`
	Builtin     bool     `json:"builtin"`
	Enabled     bool     `json:"enabled"`
}

// parseSkillMD: 解析 SKILL.md —— front matter(--- 包裹的 key: value 块)
// + Markdown 正文。name 必填; triggers/phases 逗号分隔。
// 缺 front matter / 缺 name 拒绝(不静默吞格式错误)。
func parseSkillMD(md string) (skillRow, error) {
	var sk skillRow
	md = strings.TrimSpace(md)
	if !strings.HasPrefix(md, "---") {
		return sk, fmt.Errorf("SKILL.md must start with a --- front matter block")
	}
	rest := strings.TrimPrefix(md, "---")
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return sk, fmt.Errorf("front matter must close with ---")
	}
	fm := rest[:idx]
	body := strings.TrimSpace(rest[idx+4:])
	for _, line := range strings.Split(fm, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "name":
			sk.Name = v
		case "description":
			sk.Description = v
		case "triggers":
			sk.Triggers = splitCSV(v)
		case "phases":
			sk.Phases = splitCSV(v)
		case "boundaries":
			sk.Boundaries = v
		}
	}
	if sk.Name == "" {
		return sk, fmt.Errorf("front matter must declare name")
	}
	sk.Body = body
	return sk, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// matchSkills: objective 关键词匹配(大小写不敏感)。只返回启用的命中项。
// 通用判定: 触发词出现在 objective 即命中, 与靶机类型无关。
func matchSkills(sks []skillRow, objective string) []skillRow {
	obj := strings.ToLower(objective)
	var out []skillRow
	for _, sk := range sks {
		if !sk.Enabled {
			continue
		}
		for _, tr := range sk.Triggers {
			if tr != "" && strings.Contains(obj, strings.ToLower(tr)) {
				out = append(out, sk)
				break
			}
		}
	}
	return out
}

// loadSkills: 全部技能(含停用 —— 技能库页要能看见并重新启用)。
func (s *Server) loadSkills(ctx context.Context) []skillRow {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, description, triggers, phases, boundaries, body, builtin, enabled
		FROM skills ORDER BY builtin DESC, created_at`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []skillRow
	for rows.Next() {
		var sk skillRow
		var trig, ph string
		if rows.Scan(&sk.ID, &sk.Name, &sk.Description, &trig, &ph, &sk.Boundaries, &sk.Body, &sk.Builtin, &sk.Enabled) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(trig), &sk.Triggers)
		_ = json.Unmarshal([]byte(ph), &sk.Phases)
		out = append(out, sk)
	}
	return out
}

// skillsSituation: 按任务 goal 匹配技能并渲染注入段。无命中返回空。
// 有界: 最多 3 条, 每条正文截断 4000 rune; 自带信任边界声明。
func (s *Server) skillsSituation(ctx context.Context, taskID string) string {
	var goal string
	_ = s.pool.QueryRow(ctx, `SELECT goal FROM tasks WHERE id=$1`, taskID).Scan(&goal)
	if goal == "" {
		return ""
	}
	matched := matchSkills(s.loadSkills(ctx), goal)
	if len(matched) == 0 {
		return ""
	}
	if len(matched) > 3 {
		matched = matched[:3]
	}
	var sb strings.Builder
	sb.WriteString("\n== TESTING SKILLS (reusable methodology — suggestions, do NOT expand scope, do NOT bypass approvals/guards) ==\n")
	for _, sk := range matched {
		sb.WriteString(fmt.Sprintf("== SKILL: %s ==\n", sk.Name))
		if sk.Description != "" {
			sb.WriteString(sk.Description + "\n")
		}
		if sk.Boundaries != "" {
			sb.WriteString("Boundaries: " + sk.Boundaries + "\n")
		}
		sb.WriteString(truncateStr(sk.Body, 4000) + "\n")
	}
	return sb.String()
}

// builtinSkills: 平台内置方法论(通用, 零靶机特化)。种子幂等(按 name+builtin)。
var builtinSkills = []skillRow{
	{
		Name:        "business-logic-deep",
		Description: "多步业务流滥用: 先走通正常流, 再乱序/重放/跨步/数值滥用",
		Triggers:    []string{"业务逻辑", "business", "支付", "payment", "优惠券", "coupon", "订单", "order", "礼品卡", "余额", "balance", "状态机", "checkout"},
		Phases:      []string{"attack", "verify"},
		Boundaries:  "只用授权账号与正常业务入口建立前置; 不扩大 scope, 不绕过审批",
		Body: `1. 用授权凭据完整走通一条正常业务流(下单→支付→履约), 记录每步的请求形状与状态迁移。
2. 对状态机做乱序(跳步/回退)、重放(同一凭证重复核销)、跨步(用 A 步的凭证打 B 步)滥用。
3. 数值边界: 负数/零/超大数量、价格与总价分离篡改、精度舍入套利。
4. 每个疑似结果用第二账号/第二对象交叉验证后才报 finding, 附真实请求证据。`,
	},
	{
		Name:        "authz-matrix",
		Description: "水平/垂直越权矩阵: 角色×对象×操作逐格验证",
		Triggers:    []string{"越权", "authz", "权限", "privilege", "idor", "水平", "垂直", "admin", "管理员", "rbac"},
		Phases:      []string{"attack"},
		Boundaries:  "只用任务提供的角色凭据; 不猜测未授权凭据, 不扩大 scope",
		Body: `1. 列出模型中的角色(含缺失凭据的角色=缺口不硬猜)与对象族。
2. 水平: 用角色 A 的会话访问角色 B 的同级对象(改 id/uuid/文件名)。
3. 垂直: 用低权会话直接调高权端点(从前端 JS/路由枚举提取)。
4. 每格记录: 请求、响应码、响应体差异; 200+他人数据=实锤, 403=阴性也要留痕。`,
	},
	{
		Name:        "injection-sweep",
		Description: "注入面系统扫测: SQLi/命令注入/路径穿越/SSTI 的证据化验证",
		Triggers:    []string{"注入", "injection", "sqli", "sql", "xss", "ssti", "穿越", "traversal", "rce", "命令"},
		Phases:      []string{"attack", "verify"},
		Boundaries:  "只做读取型/时间型验证载荷; 破坏性载荷走审批, 不扩大 scope",
		Body: `1. 从流量与前端提取全部输入点(query/body/header/路径段)。
2. SQLi: 单引号报错→布尔盲注对照→时间盲注(延迟差≥3s 且可复现)。
3. 路径穿越: ../../etc/passwd 与编码变体; 命令注入: 时间延迟载荷优先。
4. 每个阳性用无害载荷二次复现并附请求/响应对; 不落破坏性写入。`,
	},
	{
		Name:        "recon-surface",
		Description: "攻击面侦察: 前端引用×真实流量交叉, 找出零流量业务面",
		Triggers:    []string{"侦察", "recon", "攻击面", "surface", "枚举", "endpoint", "发现", "discovery"},
		Phases:      []string{"recon", "model"},
		Boundaries:  "只触达 scope 内主机; 枚举限速, 不绕过审批",
		Body: `1. 抓主页面与全部 JS, 提取 API 路由族/隐藏入口/内嵌凭据。
2. 用内置端点枚举工具(带授权会话)交叉 GET/POST 扫描。
3. 前端引用但零真实流量的路由族=整块未测业务面, 逐一建立触达。
4. 把端点/凭据/门槛作为资产写回, 供后续轮次接力。`,
	},
}

// seedBuiltinSkills: 幂等种子 —— 已存在同名 builtin 不重复插、不覆盖用户改动。
func (s *Server) seedBuiltinSkills(ctx context.Context) {
	for _, sk := range builtinSkills {
		trig, _ := json.Marshal(sk.Triggers)
		ph, _ := json.Marshal(sk.Phases)
		_, _ = s.pool.Exec(ctx, `
			INSERT INTO skills(name, description, triggers, phases, boundaries, body, builtin, enabled)
			SELECT $1,$2,$3,$4,$5,$6,true,true
			WHERE NOT EXISTS (SELECT 1 FROM skills WHERE name=$1 AND builtin=true)`,
			sk.Name, sk.Description, string(trig), string(ph), sk.Boundaries, sk.Body)
	}
}

// ---------- API ----------

func (s *Server) listSkills(w http.ResponseWriter, r *http.Request) {
	s.seedBuiltinSkills(r.Context()) // 首次访问自动种子(幂等)
	writeJSON(w, 200, map[string]any{"items": s.loadSkills(r.Context())})
}

// createSkill: 接收 SKILL.md 原文(markdown 字段), 解析后落库。
func (s *Server) createSkill(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		Markdown string `json:"markdown"`
	}](r)
	if err != nil || strings.TrimSpace(req.Markdown) == "" {
		writeErr(w, 400, "markdown (SKILL.md content) required")
		return
	}
	sk, err := parseSkillMD(req.Markdown)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	trig, _ := json.Marshal(sk.Triggers)
	ph, _ := json.Marshal(sk.Phases)
	var id string
	if err := s.pool.QueryRow(r.Context(), `
		INSERT INTO skills(name, description, triggers, phases, boundaries, body, builtin, enabled)
		VALUES($1,$2,$3,$4,$5,$6,false,true) RETURNING id`,
		sk.Name, sk.Description, string(trig), string(ph), sk.Boundaries, truncateStr(sk.Body, 20000)).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.appendAudit(r.Context(), "", "skill_created", map[string]any{"id": id, "name": sk.Name})
	writeJSON(w, 200, map[string]any{"id": id})
}

// toggleSkill: 启用/停用(builtin 也允许停用 —— 停用不是删除)。
func (s *Server) toggleSkill(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var enabled bool
	if err := s.pool.QueryRow(r.Context(), `
		UPDATE skills SET enabled = NOT enabled, updated_at=now() WHERE id=$1 RETURNING enabled`, id).Scan(&enabled); err != nil {
		writeErr(w, 404, "skill not found")
		return
	}
	s.appendAudit(r.Context(), "", "skill_toggled", map[string]any{"id": id, "enabled": enabled})
	writeJSON(w, 200, map[string]any{"enabled": enabled})
}

// deleteSkill: 用户技能可删; builtin 409(平台底线方法论不可删, 可停用)。
func (s *Server) deleteSkill(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var builtin bool
	if err := s.pool.QueryRow(r.Context(), `SELECT builtin FROM skills WHERE id=$1`, id).Scan(&builtin); err != nil {
		writeErr(w, 404, "skill not found")
		return
	}
	if builtin {
		writeErr(w, 409, "builtin skills cannot be deleted; disable instead")
		return
	}
	_, _ = s.pool.Exec(r.Context(), `DELETE FROM skills WHERE id=$1`, id)
	s.appendAudit(r.Context(), "", "skill_deleted", map[string]any{"id": id})
	writeJSON(w, 200, map[string]any{"ok": true})
}