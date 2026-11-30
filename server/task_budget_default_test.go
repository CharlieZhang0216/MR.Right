package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// ★ 任务级预算默认值按长思考主模型(deepseek-v4-pro)校准:
// 默认 5/2/14 与控制台新建任务表单同口径 —— 3/2/8 的旧默认在 pro 下
// 深链验证轮次不足(多步业务逻辑漏洞漏检多为预算深度问题, ADR-010)。
// 默认值只影响"未显式传预算"的调用方; 显式值(含更小的值)必须原样尊重。
func createTaskForBudgetTest(t *testing.T, s *Server, body string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("create task failed: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("no task id in response: %v", created)
	}
	get := httptest.NewRequest("GET", "/api/tasks/"+id, nil)
	get.SetPathValue("id", id)
	grec := httptest.NewRecorder()
	s.getTask(grec, get)
	if grec.Code != 200 {
		t.Fatalf("get task failed: %d %s", grec.Code, grec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(grec.Body.Bytes(), &out)
	b, _ := out["budget"].(map[string]any)
	if b == nil {
		t.Fatalf("no budget in task detail: %v", out)
	}
	return b
}

func TestCreateTaskDefaultBudgetMatchesProCalibration(t *testing.T) {
	s, _ := llmPoolFixture(t)
	// 不带 budget 字段与带空 budget 对象两条路径都必须落到同一默认。
	for _, body := range []string{
		`{"title":"qa-default","scope":["mr-range"]}`,
		`{"title":"qa-empty-budget","scope":["mr-range"],"budget":{}}`,
	} {
		b := createTaskForBudgetTest(t, s, body)
		if b["max_rounds"] != float64(5) || b["workers"] != float64(2) || b["max_turns"] != float64(14) {
			t.Errorf("default budget must be 5/2/14 (pro-calibrated, UI-consistent), got %v", b)
		}
	}
}

func TestCreateTaskExplicitBudgetIsRespected(t *testing.T) {
	s, _ := llmPoolFixture(t)
	// 显式小预算不得被默认值抬高: 校准只改缺省, 不改用户决定。
	b := createTaskForBudgetTest(t, s,
		`{"title":"qa-explicit","scope":["mr-range"],"budget":{"max_rounds":1,"workers":1,"max_turns":4}}`)
	if b["max_rounds"] != float64(1) || b["workers"] != float64(1) || b["max_turns"] != float64(4) {
		t.Errorf("explicit budget must be preserved verbatim, got %v", b)
	}
	// 部分显式: 传了的尊重, 没传的补默认。
	b = createTaskForBudgetTest(t, s,
		`{"title":"qa-partial","scope":["mr-range"],"budget":{"max_rounds":9}}`)
	if b["max_rounds"] != float64(9) || b["workers"] != float64(2) || b["max_turns"] != float64(14) {
		t.Errorf("partial budget must merge explicit + defaults, got %v", b)
	}
}
