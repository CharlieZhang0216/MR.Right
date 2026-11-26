package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ★ P2-7: 投递引擎契约。
//
// 锁死四条最容易在真实部署里翻车的行为:
//  1. 通知子系统坏掉不得回滚业务写入(SAVEPOINT 盲插);
//  2. 先取额度再领行(反过来会让无额度的行被租约锁死);
//  3. 租约 + SKIP LOCKED 防多副本重复投递;
//  4. HTTP 200 但业务 code != 0 必须算失败(否则用户以为推送成功了)。
func notifyFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

// allowLoopbackForTest 显式开启逃生口: httptest 服务器监听 127.0.0.1,
// 而默认 SSRF 策略拒绝环回。需要真实 HTTP 往返的用例必须显式开启 ——
// 这是夹具配置, 不是放宽产品默认值(默认仍拒环回, 另有专门用例锁死)。
func allowLoopbackForTest(t *testing.T, s *Server, ctx context.Context) {
	t.Helper()
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO settings(key,value) VALUES('notify.allow_loopback','true')
		ON CONFLICT (key) DO UPDATE SET value='true'`); err != nil {
		t.Fatal(err)
	}
}

func addChannel(t *testing.T, s *Server, ctx context.Context, name, kind, url, events, minSev string, rate int) string {
	t.Helper()
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO notify_channels(name, kind, url, events, min_severity, rate_per_min)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
		name, kind, url, events, minSev, rate).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// 事件扇出: 只发给订阅了该类型且严重度达标的启用渠道。
func TestNotifyFanoutRespectsSubscriptionAndSeverity(t *testing.T) {
	s, ctx := notifyFixture(t)
	all := addChannel(t, s, ctx, "all", "webhook", "http://a.test/h", `[]`, "low", 60)
	highOnly := addChannel(t, s, ctx, "high", "webhook", "http://b.test/h", `["finding"]`, "high", 60)
	doneOnly := addChannel(t, s, ctx, "done", "webhook", "http://c.test/h", `["task_done"]`, "low", 60)
	off := addChannel(t, s, ctx, "off", "webhook", "http://d.test/h", `[]`, "low", 60)
	if _, err := s.pool.Exec(ctx, `UPDATE notify_channels SET enabled=false WHERE id=$1`, off); err != nil {
		t.Fatal(err)
	}

	emit := func(kind, sev string) {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		emitNotifyEvent(ctx, tx, "task-1", kind, sev, "t", "b", map[string]any{})
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	emit("finding", "low")
	emit("finding", "critical")
	emit("task_done", "")

	count := func(ch string) int {
		var n int
		_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM notify_deliveries WHERE channel_id=$1`, ch).Scan(&n)
		return n
	}
	if got := count(all); got != 3 {
		t.Errorf("empty subscription means all events, got %d", got)
	}
	if got := count(highOnly); got != 1 {
		t.Errorf("high-only channel must skip the low finding, got %d", got)
	}
	if got := count(doneOnly); got != 1 {
		t.Errorf("task_done channel must only get task_done, got %d", got)
	}
	if got := count(off); got != 0 {
		t.Errorf("disabled channel must get nothing, got %d", got)
	}
}

// ★ 通知表坏掉不得回滚业务写入。
func TestNotifyEmitFailureDoesNotRollbackBusinessWrite(t *testing.T) {
	s, ctx := notifyFixture(t)
	addChannel(t, s, ctx, "c", "webhook", "http://a.test/h", `[]`, "low", 60)
	// 制造通知子系统故障: 删掉投递表。
	if _, err := s.pool.Exec(ctx, `DROP TABLE notify_deliveries CASCADE`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 业务写入
	if _, err := tx.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('biz-1','x','done','[]')`); err != nil {
		t.Fatal(err)
	}
	emitNotifyEvent(ctx, tx, "biz-1", "task_done", "", "done", "", map[string]any{})
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("business commit must survive a broken notify subsystem: %v", err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE id='biz-1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("business row was lost because notification failed")
	}
}

// ★ 先取额度再领行: 额度耗尽时不得把行领走(否则行被租约锁死)。
func TestNotifyRateLimitDoesNotConsumeRowsWhenExhausted(t *testing.T) {
	s, ctx := notifyFixture(t)
	ch := addChannel(t, s, ctx, "c", "webhook", "http://a.test/h", `[]`, "low", 2)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)
	tx2, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx2, "t", "task_done", "", "y", "", map[string]any{})
	_ = tx2.Commit(ctx)

	// 取光额度(容量 = rate_per_min = 2)
	for i := 0; i < 2; i++ {
		ok, err := s.takeRateToken(ctx, ch, 2)
		if err != nil || !ok {
			t.Fatalf("token %d should be available: ok=%v err=%v", i, ok, err)
		}
	}
	if ok, _ := s.takeRateToken(ctx, ch, 2); ok {
		t.Fatal("bucket must be exhausted after capacity is consumed")
	}
	// 额度耗尽后, 行必须仍是 pending(没被领走)
	var pending int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM notify_deliveries WHERE channel_id=$1 AND status='pending'`, ch).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 2 {
		t.Errorf("rows must stay pending when no quota is left, got %d", pending)
	}
}

// 租约: 已领取且租约未过期的行不得被再次领取。
func TestNotifyLeasePreventsDoubleDelivery(t *testing.T) {
	s, ctx := notifyFixture(t)
	ch := addChannel(t, s, ctx, "c", "webhook", "http://a.test/h", `[]`, "low", 60)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)

	j1, err := s.claimDelivery(ctx, ch)
	if err != nil {
		t.Fatalf("first claim must succeed: %v", err)
	}
	if _, err := s.claimDelivery(ctx, ch); err == nil {
		t.Fatal("a leased row must not be claimable again")
	}
	// 租约过期后可重新领取(崩溃恢复)。
	if _, err := s.pool.Exec(ctx, `UPDATE notify_deliveries SET lease_until=now()-interval '1 minute' WHERE id=$1`, j1.ID); err != nil {
		t.Fatal(err)
	}
	j2, err := s.claimDelivery(ctx, ch)
	if err != nil {
		t.Fatalf("expired lease must be reclaimable: %v", err)
	}
	if j2.ID != j1.ID {
		t.Error("reclaim must target the same row")
	}
	if j2.Attempts != 2 {
		t.Errorf("attempts must increment on reclaim, got %d", j2.Attempts)
	}
	// 超过重试上限不再领取。
	if _, err := s.pool.Exec(ctx, `UPDATE notify_deliveries SET attempts=5, lease_until=now()-interval '1 minute' WHERE id=$1`, j1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.claimDelivery(ctx, ch); err == nil {
		t.Error("exhausted attempts must stop retrying")
	}
}

// ★ HTTP 200 但业务失败必须算失败, 且错误正文脱敏。
func TestNotifyTreatsVendorBodyErrorAsFailure(t *testing.T) {
	s, ctx := notifyFixture(t)
	allowLoopbackForTest(t, s, ctx)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"errcode":93000,"errmsg":"invalid webhook url"}`)
	}))
	defer srv.Close()
	ch := addChannel(t, s, ctx, "wecom", "wecom", srv.URL+"/cgi-bin/webhook/send?key=secret-key-123", `[]`, "low", 60)
	c, err := s.loadNotifyChannel(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)
	job, err := s.claimDelivery(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	e := notifyEvent{ID: job.EventID, Kind: "task_done", Title: "x"}
	if err := s.deliverOnce(ctx, c, e, job.ID); err == nil {
		t.Fatal("errcode != 0 must be treated as a failure, not success")
	}
	var status, lastErr string
	if err := s.pool.QueryRow(ctx, `SELECT status, last_error FROM notify_deliveries WHERE id=$1`, job.ID).Scan(&status, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Errorf("status must be failed, got %q", status)
	}
	if !strings.Contains(lastErr, "93000") {
		t.Errorf("vendor error code must be recorded for troubleshooting, got %q", lastErr)
	}
	if strings.Contains(lastErr, "secret-key-123") {
		t.Errorf("delivery history leaked the webhook token: %q", lastErr)
	}
}

// 成功投递必须标记 sent 并清空租约。
func TestNotifySuccessfulDeliveryIsRecorded(t *testing.T) {
	s, ctx := notifyFixture(t)
	allowLoopbackForTest(t, s, ctx)
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	ch := addChannel(t, s, ctx, "hook", "webhook", srv.URL+"/hook", `[]`, "low", 60)
	c, _ := s.loadNotifyChannel(ctx, ch)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "task-9", "finding", "high", "IDOR", "detail", map[string]any{})
	_ = tx.Commit(ctx)
	job, _ := s.claimDelivery(ctx, ch)
	var e notifyEvent
	_ = s.pool.QueryRow(ctx, `SELECT id, task_id, kind, severity, title, body FROM notify_events WHERE id=$1`, job.EventID).
		Scan(&e.ID, &e.TaskID, &e.Kind, &e.Severity, &e.Title, &e.Body)
	if err := s.deliverOnce(ctx, c, e, job.ID); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if got["title"] != "IDOR" || got["task_id"] != "task-9" {
		t.Errorf("structured payload wrong: %#v", got)
	}
	var status string
	var lease *time.Time
	_ = s.pool.QueryRow(ctx, `SELECT status, lease_until FROM notify_deliveries WHERE id=$1`, job.ID).Scan(&status, &lease)
	if status != "sent" {
		t.Errorf("status must be sent, got %q", status)
	}
	if lease != nil {
		t.Error("lease must be cleared after completion")
	}
}

// SSRF: 指向环回的渠道必须投递失败, 且不得真的连上。
func TestNotifyDeliveryBlocksLoopbackTarget(t *testing.T) {
	s, ctx := notifyFixture(t)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close() // httptest 监听 127.0.0.1
	ch := addChannel(t, s, ctx, "loop", "webhook", srv.URL+"/hook", `[]`, "low", 60)
	c, _ := s.loadNotifyChannel(ctx, ch)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)
	job, _ := s.claimDelivery(ctx, ch)
	if err := s.deliverOnce(ctx, c, notifyEvent{Title: "x"}, job.ID); err == nil {
		t.Fatal("loopback target must be refused")
	}
	if hits != 0 {
		t.Errorf("the request must never reach the loopback server, hits=%d", hits)
	}
	// 显式逃生口开启后放行(本机调试场景)。
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO settings(key,value) VALUES('notify.allow_loopback','true')
		ON CONFLICT (key) DO UPDATE SET value='true'`); err != nil {
		t.Fatal(err)
	}
	// 失败那次仍持有租约, 显式让它过期后再领 —— 否则这里会静默跳过,
	// 逃生口路径根本没被验证到。
	if _, err := s.pool.Exec(ctx, `
		UPDATE notify_deliveries SET status='pending', lease_until=NULL WHERE channel_id=$1`, ch); err != nil {
		t.Fatal(err)
	}
	job2, err := s.claimDelivery(ctx, ch)
	if err != nil {
		t.Fatalf("must be able to reclaim after resetting the lease: %v", err)
	}
	if err := s.deliverOnce(ctx, c, notifyEvent{Title: "x"}, job2.ID); err != nil {
		t.Errorf("escape hatch must permit loopback: %v", err)
	}
	if atomic.LoadInt32(&hits) == 0 {
		t.Error("with the escape hatch on the request must actually be delivered")
	}
}

// 迁移幂等且不丢配置。
func TestNotifyMigrationIsIdempotent(t *testing.T) {
	s, ctx := notifyFixture(t)
	addChannel(t, s, ctx, "c", "webhook", "http://a.test/h", `[]`, "low", 60)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)
	for i := 0; i < 2; i++ {
		if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
			t.Fatalf("re-applying schema #%d: %v", i, err)
		}
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM notify_deliveries`).Scan(&n)
	if n != 1 {
		t.Fatalf("migration must not drop deliveries, got %d", n)
	}
}
