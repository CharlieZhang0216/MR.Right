package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ★ 2026-11-30 长思考模型输出预算契约。
// deepseek-v4-pro/flash 默认 effort=high 时 reasoning 占用输出额度:
// worker 级提示词实测 reasoning 2 万字符, 1200/6000 上限 content 全空
// (finish=length) → worker 拿空串走 invalid 循环烧光轮次。
// 契约: worker 决策调用 ≥4000, salvage(最重提示词) ≥6000。
// 上限只是天花板, 不强迫模型多输出; 配合 profile 级 effort=low 思考减半。
func TestWorkerLLMBudgetFitsReasoningModels(t *testing.T) {
	var gotMax int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotMax = body.MaxTokens
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"text":"{\"action\":\"report\",\"summary\":\"ok\"}","model":"m"}`)
	}))
	defer srv.Close()
	c := &Client{cfg: Config{Server: srv.URL, Token: "t", TaskID: "task"}, http: &http.Client{Timeout: 5 * time.Second}}

	if _, err := c.llm("i1", []map[string]string{{"role": "user", "content": "hi"}}); err != nil {
		t.Fatal(err)
	}
	if gotMax < 4000 {
		t.Errorf("worker decision budget must fit reasoning models (>=4000), got %d", gotMax)
	}

	salvage := c.salvageReport("i1", []map[string]string{{"role": "user", "content": "hi"}})
	if salvage == nil {
		t.Fatal("salvage must parse the report")
	}
	if gotMax < 6000 {
		t.Errorf("salvage carries the heaviest prompt (full step outputs); budget must be >=6000, got %d", gotMax)
	}
}
