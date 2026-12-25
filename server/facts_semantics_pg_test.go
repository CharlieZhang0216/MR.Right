package server

// facts_semantics_pg_test.go —— 遗留两项修复的真实 DB 契约:
// ① surface na 语义派生关闭攻击面维度(fail-closed + 矛盾撤销);
// ② 终态 gaps 随 established facts 刷新(done-gate 与渲染)。

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// surface:/api/payment 凭全 404 证据关闭 → payment-state 维度派生关闭,
// 不再挂 gap; 真实 2xx 到达 → 声明重开 + 派生撤销, 缺口复活。
func TestSurfaceNADerivesDimensionClosurePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9501,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/payment',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/payment","reason":"route family absent: all probes 404","method":"GET","url":"http://shop.test:8080/api/payment"}]}`)
	na := s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["surface:/api/payment"]; !ok {
		t.Fatalf("surface disposition must be active: %v", na)
	}
	if reason, ok := na["payment-state"]; !ok || !strings.HasPrefix(reason, "derived from surface:/api/payment") {
		t.Fatalf("payment-state must be derived-closed with provenance: %v", na)
	}
	// 覆盖判定: payment-state 不再挂 gap
	gaps, _ := s.coverageSplit(ctx, "fa-t1")
	for _, g := range gaps {
		if strings.HasPrefix(g, "payment-state") {
			t.Fatalf("derived-closed dimension must not stay a gap: %v", gaps)
		}
	}
	// 控制台 dispositions API: 派生单列, 不混入原始声明
	req := httptest.NewRequest("GET", "/api/tasks/fa-t1/dispositions", nil)
	req.SetPathValue("id", "fa-t1")
	rec := httptest.NewRecorder()
	s.taskDispositionsAPI(rec, req)
	var body struct {
		Dispositions []struct{ Dimension string } `json:"dispositions"`
		Derived      []struct {
			Dimension, Reason string
		} `json:"derived"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, d := range body.Dispositions {
		if d.Dimension == "payment-state" {
			t.Fatal("derived closure must not masquerade as a worker declaration")
		}
	}
	foundDerived := false
	for _, d := range body.Derived {
		if d.Dimension == "payment-state" && strings.Contains(d.Reason, "surface:/api/payment") {
			foundDerived = true
		}
	}
	if !foundDerived {
		t.Fatalf("derived list must carry provenance: %+v", body.Derived)
	}
	// 矛盾 2xx → 声明重开, 派生关闭随之撤销, 缺口复活
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9502,'fa-t1','shop.test:8080','POST','http://shop.test:8080/api/payment',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	na = s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["payment-state"]; ok {
		t.Fatal("contradicting 2xx must revoke the derived closure")
	}
	gaps, _ = s.coverageSplit(ctx, "fa-t1")
	hasPaymentGap := false
	for _, g := range gaps {
		if strings.HasPrefix(g, "payment-state") {
			hasPaymentGap = true
		}
	}
	if !hasPaymentGap {
		t.Fatalf("payment-state gap must revive after reopen: %v", gaps)
	}
}

// fail-closed: 零流量的 surface 声明(证据是别的路径)不派生维度关闭;
// 面下混有真实 2xx 也不派生。
func TestSurfaceNADerivationFailClosedPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	// 证据请求在 /api/elsewhere, /api/payment 本身零流量
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9601,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/elsewhere',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/payment","reason":"absent","method":"GET","url":"http://shop.test:8080/api/elsewhere"}]}`)
	na := s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["payment-state"]; ok {
		t.Fatal("zero traffic on the surface must not derive closure (fail-closed)")
	}
	// 补一条 payment 面 404 → 派生生效; 再补一条 2xx → 派生撤销
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9602,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/payment',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.activeDispositions(ctx, "fa-t1")["payment-state"]; !ok {
		t.Fatal("all-failed surface traffic must derive closure")
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9603,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/payment/list',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.activeDispositions(ctx, "fa-t1")["payment-state"]; ok {
		t.Fatal("subpath 2xx must revoke derivation")
	}
}

// 终态 gaps 刷新: modeler 早期 "no admin session" 缺口在事实链建立
// admin 会话后不再卡 done-gate; invalidate 后缺口复活(fail-closed)。
func TestPlanGapsRefreshWithFactsPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	p := &testPlan{Gaps: []string{"No authenticated admin session obtained", "no payment domain on target"}}
	s.saveTestPlan(ctx, "fa-t1", p)
	// 事实未建立: 缺口保持
	gaps := s.planGaps(ctx, "fa-t1")
	if !containsStr(gaps, "No authenticated admin session obtained") {
		t.Fatalf("unresolved gap must stay: %v", gaps)
	}
	// 事实建立(admin 会话) → 缺口从消费侧消失, 原始声明保留
	wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"session.admin","value":"admin session token tok-abc","evidence":"POST /auth/login -> 200 role=admin Set-Cookie"}]}`)
	gaps = s.planGaps(ctx, "fa-t1")
	if containsStr(gaps, "No authenticated admin session obtained") {
		t.Fatalf("fact-established gap must be filtered from the gate: %v", gaps)
	}
	if !containsStr(gaps, "no payment domain on target") {
		t.Fatalf("unrelated gap must stay: %v", gaps)
	}
	stored := s.loadTestPlan(ctx, "fa-t1")
	if !containsStr(stored.Gaps, "No authenticated admin session obtained") {
		t.Fatal("original declaration must stay auditable in the stored plan")
	}
	// situation 渲染: 已解决单列, 不再要求写进终态摘要
	sit := s.planSituation(ctx, "fa-t1")
	if !strings.Contains(sit, "Resolved plan gaps") || strings.Contains(sit, "must remain in the final partial-coverage summary):\n  - No authenticated admin session") {
		t.Fatalf("situation must separate resolved gaps: %s", sit)
	}
	// invalidate(带证据) → 事实消失, 缺口复活
	wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"session.admin","invalidate":true,"evidence":"GET /me -> 401 session expired"}]}`)
	gaps = s.planGaps(ctx, "fa-t1")
	if !containsStr(gaps, "No authenticated admin session obtained") {
		t.Fatalf("invalidated fact must revive the gap: %v", gaps)
	}
}