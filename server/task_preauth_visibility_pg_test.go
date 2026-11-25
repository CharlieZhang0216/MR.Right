package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// 预授权是「无人值守写放行」的高权限开关: 创建时可设, 但任务详情 API 一度
// 不回传 —— 用户跑完无人值守任务后无法从控制台确认该开关当时是否生效。
// 本测试锁死 getTask 必须回传 preauth_writes / preauth_writes_at。
func TestGetTaskExposesPreauthPostgresOptional(t *testing.T) {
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
		INSERT INTO tasks(id,title,status,preauth_writes,preauth_writes_at)
		VALUES('preauth-on','synthetic','done',true,now()),
		      ('preauth-off','synthetic','done',false,NULL)`); err != nil {
		t.Fatal(err)
	}
	s := &Server{pool: db}
	get := func(id string) map[string]any {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/tasks/"+id, nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.getTask(rec, req)
		if rec.Code != 200 {
			t.Fatalf("getTask %s: status %d body %s", id, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	on := get("preauth-on")
	if v, ok := on["preauth_writes"].(bool); !ok || !v {
		t.Fatalf("preauth-enabled task must expose preauth_writes=true, got %#v", on["preauth_writes"])
	}
	if ts, ok := on["preauth_writes_at"].(string); !ok || ts == "" {
		t.Fatalf("preauth-enabled task must expose grant timestamp, got %#v", on["preauth_writes_at"])
	}
	off := get("preauth-off")
	if v, ok := off["preauth_writes"].(bool); !ok || v {
		t.Fatalf("default task must expose preauth_writes=false, got %#v", off["preauth_writes"])
	}
	if off["preauth_writes_at"] != nil {
		t.Fatalf("default task must expose null grant timestamp, got %#v", off["preauth_writes_at"])
	}
}
