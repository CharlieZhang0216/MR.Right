package server

// skills_pg_test.go —— SKILL.md 技能系统(#195, 借鉴 ARTEX Skills)契约。
// 技能是可复用测试方法论: front matter 触发词 + 阶段/边界 + Markdown 正文,
// 按任务 objective 关键词匹配注入 planner situation。
// 信任边界:
//   1. 技能是建议不是授权 —— 注入文本自带 no-scope-expansion 声明;
//   2. builtin 技能不可删(平台底线方法论), 可停用;
//   3. 匹配只看关键词, 与靶机类型无关(通用);
//   4. 注入有界(条数+长度), 不撑爆 prompt。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// SK-01: SKILL.md 解析 —— front matter 提取 name/triggers/phases/boundaries,
// 正文保留; 缺 front matter 拒绝(不静默吞格式错误)。
func TestParseSkillMD(t *testing.T) {
	md := `---
name: business-logic-deep
description: 多步业务流滥用方法论
triggers: 业务逻辑, business, 支付, coupon
phases: attack, verify
boundaries: 不扩大 scope, 不绕过审批
---
# 方法论
1. 先走通正常业务流
2. 再乱序/重放/跨步滥用`
	sk, err := parseSkillMD(md)
	if err != nil {
		t.Fatal(err)
	}
	if sk.Name != "business-logic-deep" || len(sk.Triggers) != 4 || len(sk.Phases) != 2 {
		t.Fatalf("front matter wrong: %+v", sk)
	}
	if !strings.Contains(sk.Body, "乱序/重放") || strings.Contains(sk.Body, "---") {
		t.Fatalf("body must keep markdown without front matter: %q", sk.Body)
	}
	if sk.Boundaries == "" {
		t.Fatal("boundaries must parse")
	}
	if _, err := parseSkillMD("# no front matter"); err == nil {
		t.Fatal("missing front matter must be rejected")
	}
	if _, err := parseSkillMD("---\ndescription: x\n---\nbody"); err == nil {
		t.Fatal("missing name must be rejected")
	}
}

// SK-02: 关键词匹配 —— 命中触发词才注入; 大小写不敏感; 停用不匹配;
// 无命中返回空(不硬塞)。
func TestSkillMatching(t *testing.T) {
	sks := []skillRow{
		{Name: "biz", Triggers: []string{"业务逻辑", "coupon"}, Enabled: true, Body: "biz body"},
		{Name: "inj", Triggers: []string{"injection", "sqli"}, Enabled: true, Body: "inj body"},
		{Name: "off", Triggers: []string{"业务"}, Enabled: false, Body: "off body"},
	}
	got := matchSkills(sks, "重点测试优惠券 coupon 的业务逻辑缺陷")
	if len(got) != 1 || got[0].Name != "biz" {
		t.Fatalf("must match only enabled trigger hits, got %+v", got)
	}
	got = matchSkills(sks, "SQLi and INJECTION sweep")
	if len(got) != 1 || got[0].Name != "inj" {
		t.Fatalf("case-insensitive match failed, got %+v", got)
	}
	if got := matchSkills(sks, "端口扫描"); len(got) != 0 {
		t.Fatalf("no trigger hit must return empty, got %+v", got)
	}
}

// SK-03: PG —— builtin 种子幂等; 用户技能 CRUD; builtin 删除 409;
// 停用后不参与匹配。
func TestSkillsCRUDPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	s.seedBuiltinSkills(ctx)
	s.seedBuiltinSkills(ctx) // 幂等
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM skills WHERE builtin=true`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 3 {
		t.Fatalf("builtin skills must be seeded (>=3), got %d", n)
	}
	// 用户技能创建(SKILL.md 原文提交)
	md := "---\nname: qa-custom\ntriggers: 优惠券\nphases: attack\n---\n# 自定义方法论\n步骤一"
	req := httptest.NewRequest("POST", "/api/skills", strings.NewReader(`{"markdown":`+jsonStr(md)+`}`))
	rec := httptest.NewRecorder()
	s.createSkill(rec, req)
	if rec.Code != 200 {
		t.Fatalf("create skill: %d %s", rec.Code, rec.Body.String())
	}
	var created struct{ ID string `json:"id"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	// builtin 删除必须 409
	var bid string
	_ = s.pool.QueryRow(ctx, `SELECT id FROM skills WHERE builtin=true LIMIT 1`).Scan(&bid)
	dreq := httptest.NewRequest("DELETE", "/api/skills/"+bid, nil)
	dreq.SetPathValue("id", bid)
	drec := httptest.NewRecorder()
	s.deleteSkill(drec, dreq)
	if drec.Code != 409 {
		t.Fatalf("builtin delete must 409, got %d", drec.Code)
	}
	// 用户技能可删
	dreq2 := httptest.NewRequest("DELETE", "/api/skills/"+created.ID, nil)
	dreq2.SetPathValue("id", created.ID)
	drec2 := httptest.NewRecorder()
	s.deleteSkill(drec2, dreq2)
	if drec2.Code != 200 {
		t.Fatalf("user skill delete: %d %s", drec2.Code, drec2.Body.String())
	}
}

// SK-04: situation 注入 —— 命中技能带边界声明; 无命中不注入;
// 注入有界(最多 3 条, 正文截断)。
func TestSkillsSituationPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	s.seedBuiltinSkills(ctx)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,goal,status,scope)
		VALUES('sk-task','t','找出优惠券重复核销与支付状态机的业务逻辑漏洞','running','["x.test"]')`); err != nil {
		t.Fatal(err)
	}
	out := s.skillsSituation(ctx, "sk-task")
	if !strings.Contains(out, "TESTING SKILLS") {
		t.Fatalf("matched skills must inject with header, got %q", out)
	}
	if !strings.Contains(out, "do NOT expand scope") || !strings.Contains(out, "do NOT bypass approvals") {
		t.Fatalf("injection must carry trust boundary, got %q", out)
	}
	// 无命中任务: 不注入
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,goal,status,scope)
		VALUES('sk-none','t','zzz qqq','running','["x.test"]')`); err != nil {
		t.Fatal(err)
	}
	if out := s.skillsSituation(ctx, "sk-none"); out != "" {
		t.Fatalf("no match must inject nothing, got %q", out)
	}
	// 有界: 塞 10 个全命中技能, 注入最多 3 条
	for i := 0; i < 10; i++ {
		if _, err := s.pool.Exec(ctx, `INSERT INTO skills(name,triggers,body,enabled)
			VALUES($1,'["业务逻辑"]',$2,true)`, "bulk-"+string(rune('a'+i)), strings.Repeat("x", 9000)); err != nil {
			t.Fatal(err)
		}
	}
	out = s.skillsSituation(ctx, "sk-task")
	if strings.Count(out, "== SKILL:") > 3 {
		t.Fatal("injection must cap at 3 skills")
	}
	if len(out) > 20000 {
		t.Fatalf("injection must be bounded, got %d bytes", len(out))
	}
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

var _ = context.Background