package server

// handoff_pg_test.go —— Operator Handoff 契约(借鉴 ARTEX ask_operator)。
// worker 提问 → pending; 控制台回答 → answered + 答案回传; skip → worker
// 收到明确跳过指示; 超时 → expired(诚实降级, 不伪造答案)。
// 问答入审计链; 删除任务级联清理。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func handoffFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES('ho-t1','synthetic','running','["http://shop.test:8080"]');
		INSERT INTO intents(id,task_id,round,seq,objective,target,status)
		VALUES('ho-i1','ho-t1',1,1,'test login flow','http://shop.test:8080','running')`); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

// ask 走 internal 面(短超时参数便于测试): 提问立即返回 pending + id,
// 不阻塞 HTTP(与审批不同 —— handoff 等待由 runner 单独长轮询)。
func TestHandoffAskCreatesPendingPostgresOptional(t *testing.T) {
	s, ctx := handoffFixture(t)
	req := httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(
		`{"task_id":"ho-t1","intent_id":"ho-i1","question":"Do you have test credentials for /login?","context":"login form found, no known creds"}`))
	rec := httptest.NewRecorder()
	s.internalAsk(rec, req)
	if rec.Code != 200 {
		t.Fatalf("ask http %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	id, _ := out["id"].(string)
	if id == "" || out["status"] != "pending" {
		t.Fatalf("ask must return pending id: %v", out)
	}
	var q, st string
	if err := s.pool.QueryRow(ctx, `SELECT question, status FROM operator_questions WHERE id=$1`, id).Scan(&q, &st); err != nil {
		t.Fatal(err)
	}
	if st != "pending" || !strings.Contains(q, "credentials") {
		t.Fatalf("row: %s %s", st, q)
	}
	// 空问题拒绝
	req = httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ho-t1","question":"  "}`))
	rec = httptest.NewRecorder()
	s.internalAsk(rec, req)
	if rec.Code != 400 {
		t.Fatalf("empty question must 400, got %d", rec.Code)
	}
	// 不存在的任务拒绝(不可把问题挂到幽灵任务上)
	req = httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ghost","question":"x?"}`))
	rec = httptest.NewRecorder()
	s.internalAsk(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown task must 404, got %d", rec.Code)
	}
}

func TestHandoffAnswerFlowPostgresOptional(t *testing.T) {
	s, _ := handoffFixture(t)
	// 提问
	req := httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(
		`{"task_id":"ho-t1","intent_id":"ho-i1","question":"MFA code needed"}`))
	rec := httptest.NewRecorder()
	s.internalAsk(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	id := out["id"].(string)

	// 控制台列表: pending 可见, 带任务/意图/问题
	lreq := httptest.NewRequest("GET", "/api/questions?status=pending", nil)
	lrec := httptest.NewRecorder()
	s.listQuestions(lrec, lreq)
	if lrec.Code != 200 {
		t.Fatalf("list http %d", lrec.Code)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(lrec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0]["question"] != "MFA code needed" {
		t.Fatalf("list: %v", list.Items)
	}

	// 回答前 poll: 仍 pending(runner 长轮询语义)
	poll := func() map[string]any {
		preq := httptest.NewRequest("POST", "/api/internal/ask/wait", strings.NewReader(`{"id":"`+id+`","wait_ms":50}`))
		prec := httptest.NewRecorder()
		s.internalAskWait(prec, preq)
		var po map[string]any
		_ = json.Unmarshal(prec.Body.Bytes(), &po)
		return po
	}
	if po := poll(); po["status"] != "pending" {
		t.Fatalf("poll before answer: %v", po)
	}

	// 控制台回答
	areq := httptest.NewRequest("POST", "/api/questions/"+id+"/answer", strings.NewReader(`{"answer":"code=482913"}`))
	areq.SetPathValue("id", id)
	arec := httptest.NewRecorder()
	s.answerQuestion(arec, areq)
	if arec.Code != 200 {
		t.Fatalf("answer http %d: %s", arec.Code, arec.Body.String())
	}
	// 回答后 poll: answered + 答案原文
	po := poll()
	if po["status"] != "answered" || po["answer"] != "code=482913" {
		t.Fatalf("poll after answer: %v", po)
	}
	// 重复回答 409(终局不可改写)
	areq = httptest.NewRequest("POST", "/api/questions/"+id+"/answer", strings.NewReader(`{"answer":"other"}`))
	areq.SetPathValue("id", id)
	arec = httptest.NewRecorder()
	s.answerQuestion(arec, areq)
	if arec.Code != 409 {
		t.Fatalf("second answer must 409, got %d", arec.Code)
	}
	// 空答案拒绝
	req = httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ho-t1","question":"q2"}`))
	rec = httptest.NewRecorder()
	s.internalAsk(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	id2 := out["id"].(string)
	areq = httptest.NewRequest("POST", "/api/questions/"+id2+"/answer", strings.NewReader(`{"answer":"   "}`))
	areq.SetPathValue("id", id2)
	arec = httptest.NewRecorder()
	s.answerQuestion(arec, areq)
	if arec.Code != 400 {
		t.Fatalf("empty answer must 400, got %d", arec.Code)
	}
	// skip: worker 收到明确跳过指示(不是伪造答案)
	sreq := httptest.NewRequest("POST", "/api/questions/"+id2+"/answer", strings.NewReader(`{"skip":true}`))
	sreq.SetPathValue("id", id2)
	srec := httptest.NewRecorder()
	s.answerQuestion(srec, sreq)
	if srec.Code != 200 {
		t.Fatalf("skip http %d", srec.Code)
	}
	preq := httptest.NewRequest("POST", "/api/internal/ask/wait", strings.NewReader(`{"id":"`+id2+`","wait_ms":50}`))
	prec := httptest.NewRecorder()
	s.internalAskWait(prec, preq)
	_ = json.Unmarshal(prec.Body.Bytes(), &out)
	if out["status"] != "skipped" {
		t.Fatalf("skip status: %v", out)
	}
}

func TestHandoffExpiryAndCascadePostgresOptional(t *testing.T) {
	s, ctx := handoffFixture(t)
	req := httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ho-t1","question":"stale?"}`))
	rec := httptest.NewRecorder()
	s.internalAsk(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	id := out["id"].(string)
	// 模拟超时: created_at 回拨超过等待窗口, wait 触发 expired
	if _, err := s.pool.Exec(ctx, `UPDATE operator_questions SET created_at=now()-interval '1 hour' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	preq := httptest.NewRequest("POST", "/api/internal/ask/wait", strings.NewReader(`{"id":"`+id+`","wait_ms":50}`))
	prec := httptest.NewRecorder()
	s.internalAskWait(prec, preq)
	_ = json.Unmarshal(prec.Body.Bytes(), &out)
	if out["status"] != "expired" {
		t.Fatalf("stale question must expire, got %v", out)
	}
	// expired 后回答 409
	areq := httptest.NewRequest("POST", "/api/questions/"+id+"/answer", strings.NewReader(`{"answer":"late"}`))
	areq.SetPathValue("id", id)
	arec := httptest.NewRecorder()
	s.answerQuestion(arec, areq)
	if arec.Code != 409 {
		t.Fatalf("answer to expired must 409, got %d", arec.Code)
	}
	// 删除任务级联清理
	req = httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ho-t1","question":"cascade?"}`))
	rec = httptest.NewRecorder()
	s.internalAsk(rec, req)
	dreq := httptest.NewRequest("DELETE", "/api/tasks/ho-t1", nil)
	dreq.SetPathValue("id", "ho-t1")
	drec := httptest.NewRecorder()
	s.deleteTask(drec, dreq)
	if drec.Code != 200 {
		t.Fatalf("delete http %d: %s", drec.Code, drec.Body.String())
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM operator_questions WHERE task_id='ho-t1'`).Scan(&n)
	if n != 0 {
		t.Fatalf("delete must cascade questions, %d left", n)
	}
}

// wait 的等待窗口有界(防 runner 无限挂): wait_ms 超上限截断; 非法 id 404。
func TestHandoffWaitBoundsPostgresOptional(t *testing.T) {
	s, _ := handoffFixture(t)
	req := httptest.NewRequest("POST", "/api/internal/ask/wait", strings.NewReader(`{"id":"nope","wait_ms":50}`))
	rec := httptest.NewRecorder()
	s.internalAskWait(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown id must 404, got %d", rec.Code)
	}
	start := time.Now()
	req = httptest.NewRequest("POST", "/api/internal/ask", strings.NewReader(`{"task_id":"ho-t1","question":"bound?"}`))
	rec = httptest.NewRecorder()
	s.internalAsk(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	req = httptest.NewRequest("POST", "/api/internal/ask/wait", strings.NewReader(`{"id":"`+out["id"].(string)+`","wait_ms":999999}`))
	rec = httptest.NewRecorder()
	s.internalAskWait(rec, req)
	if elapsed := time.Since(start); elapsed > 35*time.Second {
		t.Fatalf("wait_ms must be capped, waited %v", elapsed)
	}
}