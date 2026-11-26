package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// ★ P2-7: 渠道 API 的安全契约。
// webhook URL 本身就是凭据。两条最容易出事的路径:
//  1. 前端把掩码串原样回传 → 渠道被改成 "https://x/****" 后静默失效;
//  2. 只改个名字却顺带改了地址 → 通知被悄悄指向别处。
//
// 因此: 出口一律掩码, 改地址必须 change_url=true 显式表态。
func channelAPIFixture(t *testing.T) (*Server, context.Context, map[string]any) {
	t.Helper()
	s, ctx := notifyFixture(t)
	req := httptest.NewRequest("POST", "/api/notify/channels", strings.NewReader(
		`{"name":"ops","kind":"slack","url":"https://hooks.slack.com/services/T000/B000/supersecrettoken","events":["finding"],"min_severity":"high"}`))
	rec := httptest.NewRecorder()
	s.createNotifyChannel(rec, req)
	if rec.Code != 200 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return s, ctx, out
}

func patchChannel(t *testing.T, s *Server, id, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("PATCH", "/api/notify/channels/"+id, strings.NewReader(body))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateNotifyChannel(rec, req)
	return rec.Code, rec.Body.String()
}

func TestNotifyChannelAPIsMaskCredentials(t *testing.T) {
	s, _, out := channelAPIFixture(t)
	id, _ := out["id"].(string)
	req := httptest.NewRequest("GET", "/api/notify/channels", nil)
	rec := httptest.NewRecorder()
	s.listNotifyChannels(rec, req)
	if strings.Contains(rec.Body.String(), "supersecrettoken") {
		t.Error("channel list leaked the webhook token")
	}
	if !strings.Contains(rec.Body.String(), "****") {
		t.Error("URL must be shown masked")
	}
	if !strings.Contains(rec.Body.String(), "hooks.slack.com") {
		t.Error("host must stay visible for troubleshooting")
	}
	_ = id
}

// ★ 不带 change_url 时, URL 字段一律被忽略 —— 哪怕传了个真实的新地址。
func TestNotifyChannelURLChangeRequiresExplicitIntent(t *testing.T) {
	s2, ctx, out := channelAPIFixture(t)
	id, _ := out["id"].(string)
	original := "https://hooks.slack.com/services/T000/B000/supersecrettoken"

	// 只改名字, 同时"顺带"传了别的地址 → 地址必须不变。
	if code, body := patchChannel(t, s2, id,
		`{"name":"renamed","url":"https://evil.example.com/hook"}`); code != 200 {
		t.Fatalf("rename failed: %d %s", code, body)
	}
	var got string
	if err := s2.pool.QueryRow(ctx, `SELECT url FROM notify_channels WHERE id=$1`, id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != original {
		t.Errorf("URL changed without explicit intent: %q", got)
	}
	// 掩码回传即便带 change_url 也必须拒绝。
	if code, _ := patchChannel(t, s2, id,
		`{"change_url":true,"url":"https://hooks.slack.com/services/T000/B000/****"}`); code == 200 {
		t.Error("saving a masked URL must be refused")
	}
	_ = s2.pool.QueryRow(ctx, `SELECT url FROM notify_channels WHERE id=$1`, id).Scan(&got)
	if got != original {
		t.Errorf("masked URL overwrote the real one: %q", got)
	}
	// 显式表态 + 真地址 → 生效。
	if code, body := patchChannel(t, s2, id,
		`{"change_url":true,"url":"https://hooks.slack.com/services/T1/B1/newtoken"}`); code != 200 {
		t.Fatalf("explicit change failed: %d %s", code, body)
	}
	_ = s2.pool.QueryRow(ctx, `SELECT url FROM notify_channels WHERE id=$1`, id).Scan(&got)
	if !strings.Contains(got, "newtoken") {
		t.Errorf("explicit URL change must take effect, got %q", got)
	}
}

func TestNotifyChannelValidation(t *testing.T) {
	s, _ := notifyFixture(t)
	for _, body := range []string{
		`{"kind":"telegram","url":"https://x.test/h"}`,
		`{"kind":"slack","url":"file:///etc/passwd"}`,
		`{"kind":"slack","url":""}`,
		`{"kind":"slack","url":"https://x.test/h","events":["bogus"]}`,
		`{"kind":"slack","url":"https://x.test/h","min_severity":"urgent"}`,
		`{"kind":"slack","url":"https://x.test/h","mode":"hourly"}`,
		`{"kind":"slack","url":"https://x.test/h","rate_per_min":0}`,
		`{"kind":"slack","url":"https://x.test/h","rate_per_min":9999}`,
		`not json`,
	} {
		req := httptest.NewRequest("POST", "/api/notify/channels", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.createNotifyChannel(rec, req)
		if rec.Code == 200 {
			t.Errorf("invalid create must be rejected: %s", body)
		}
	}
	// 不存在的渠道
	req := httptest.NewRequest("PATCH", "/api/notify/channels/nope", strings.NewReader(`{"name":"x"}`))
	req.SetPathValue("id", "nope")
	rec := httptest.NewRecorder()
	s.updateNotifyChannel(rec, req)
	if rec.Code != 404 {
		t.Errorf("missing channel must be 404, got %d", rec.Code)
	}
}

// 投递历史与重发。
func TestNotifyDeliveryHistoryAndRetry(t *testing.T) {
	s, ctx := notifyFixture(t)
	ch := addChannel(t, s, ctx, "c", "webhook", "https://hooks.example.com/services/secrettoken123", `[]`, "low", 60)
	tx, _ := s.pool.Begin(ctx)
	emitNotifyEvent(ctx, tx, "t", "task_done", "", "x", "", map[string]any{})
	_ = tx.Commit(ctx)
	job, err := s.claimDelivery(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	s.finishDelivery(ctx, job.ID, "failed", 500, "http 500 from https://hooks.example.com/services/secrettoken123")

	req := httptest.NewRequest("GET", "/api/notify/deliveries", nil)
	rec := httptest.NewRecorder()
	s.listNotifyDeliveries(rec, req)
	if rec.Code != 200 {
		t.Fatalf("history: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secrettoken123") {
		t.Error("delivery history leaked the webhook token")
	}
	if !strings.Contains(rec.Body.String(), "failed") {
		t.Error("failure status must be visible")
	}
	// 重发: 重置 attempts 与租约。
	rreq := httptest.NewRequest("POST", "/api/notify/deliveries/1/retry", nil)
	rreq.SetPathValue("id", itoa64(job.ID))
	rrec := httptest.NewRecorder()
	s.retryNotifyDelivery(rrec, rreq)
	if rrec.Code != 200 {
		t.Fatalf("retry: %d %s", rrec.Code, rrec.Body.String())
	}
	var status string
	var attempts int
	var lease *interface{}
	_ = lease
	if err := s.pool.QueryRow(ctx, `SELECT status, attempts FROM notify_deliveries WHERE id=$1`, job.ID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || attempts != 0 {
		t.Errorf("retry must reset the row, got status=%q attempts=%d", status, attempts)
	}
	// 重发后必须能被重新领取。
	if _, err := s.claimDelivery(ctx, ch); err != nil {
		t.Errorf("retried row must be claimable: %v", err)
	}
}
