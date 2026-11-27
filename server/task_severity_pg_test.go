package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// ★ P1-5: 任务列表必须回传漏洞严重度分档计数。
//
// 旧 listTasks 只回 findings 总数。用户看到「12 个发现」无法判断这是 12 条
// info 观察还是 3 个 critical —— 必须逐个点进任务才知道, 62 个任务时完全不可用。
//
// 契约:
//   - severity_counts 是 {critical,high,medium,low,info} 五键齐全的整数映射,
//     零发现的任务五键全 0(不是 null, 前端不必写兜底);
//   - 计数只统计该任务自己的发现, 不串任务;
//   - findings 总数仍保留(向后兼容), 且等于五档之和;
//   - 未知 severity 归入 info, 不得凭空多出一档或丢计数。
func TestListTasksExposesSeverityCountsPostgresOptional(t *testing.T) {
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO tasks(id,title,status) VALUES
		  ('sev-mixed','synthetic','done'),
		  ('sev-empty','synthetic','done'),
		  ('sev-other','synthetic','done')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO findings(task_id,title,severity) VALUES
		  ('sev-mixed','c1','critical'),
		  ('sev-mixed','c2','critical'),
		  ('sev-mixed','h1','high'),
		  ('sev-mixed','m1','medium'),
		  ('sev-mixed','l1','low'),
		  ('sev-mixed','i1','info'),
		  ('sev-mixed','i2','info'),
		  ('sev-mixed','weird','not-a-severity'),
		  ('sev-other','x1','high')`); err != nil {
		t.Fatal(err)
	}
	s := &Server{pool: db}
	req := httptest.NewRequest("GET", "/api/tasks", nil)
	rec := httptest.NewRecorder()
	s.listTasks(rec, req)
	if rec.Code != 200 {
		t.Fatalf("listTasks: %d %s", rec.Code, rec.Body.String())
	}
	// P2-10 起响应为 {items,total,window}: 解包 items, 断言不放宽。
	var resp struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	list := resp.Items
	byID := map[string]map[string]any{}
	for _, tk := range list {
		byID[tk["id"].(string)] = tk
	}
	counts := func(id string) map[string]int {
		t.Helper()
		raw, ok := byID[id]["severity_counts"].(map[string]any)
		if !ok {
			t.Fatalf("%s: severity_counts missing or not an object: %#v", id, byID[id]["severity_counts"])
		}
		out := map[string]int{}
		for _, k := range []string{"critical", "high", "medium", "low", "info"} {
			v, ok := raw[k].(float64)
			if !ok {
				t.Fatalf("%s: severity_counts[%s] missing or not a number: %#v", id, k, raw[k])
			}
			out[k] = int(v)
		}
		return out
	}
	mixed := counts("sev-mixed")
	for k, want := range map[string]int{"critical": 2, "high": 1, "medium": 1, "low": 1, "info": 3} {
		if mixed[k] != want {
			t.Errorf("sev-mixed[%s]=%d want %d", k, mixed[k], want)
		}
	}
	// 总数向后兼容, 且等于五档之和(未知 severity 归 info, 不丢计数)。
	total := int(byID["sev-mixed"]["findings"].(float64))
	sum := 0
	for _, v := range mixed {
		sum += v
	}
	if total != 8 || sum != total {
		t.Errorf("findings total=%d sum=%d want both 8", total, sum)
	}
	// 零发现任务: 五键齐全且全 0。
	for k, v := range counts("sev-empty") {
		if v != 0 {
			t.Errorf("sev-empty[%s]=%d want 0", k, v)
		}
	}
	// 不串任务。
	if other := counts("sev-other"); other["high"] != 1 || other["critical"] != 0 {
		t.Errorf("sev-other counts leaked across tasks: %#v", other)
	}
}
