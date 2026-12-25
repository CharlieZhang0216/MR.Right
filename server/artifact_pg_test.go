package server

// artifact_pg_test.go —— 截图存证持久化契约 (#196 headless browser)。
// 沙箱容器 --rm 即焚: 截图只留 workDir 路径等于没存。runner 经内部
// artifact API 上传, 控制面落盘 DataDir/artifacts/<task>/ 并登记元数据;
// 前端经 JWT API 取图。信任边界:
//  1. 内容必须是真实 PNG(魔数校验), 拒绝任意文件借道上传;
//  2. 大小上限(2MB), 超限 413 不静默截断;
//  3. 路径安全: 文件名清洗, 不得穿越出 artifacts 目录;
//  4. 读取按任务隔离, 未知 artifact 404;
//  5. 报告资产清单里 screenshot 类型有 zh/en 标签(不裸露英文 kind)。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 最小合法 PNG(1x1 透明像素), 合成测试数据。
var tinyPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
	0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
	0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x62, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
	0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
}

func artifactFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	s.cfg.DataDir = t.TempDir()
	return s, ctx
}

func postArtifact(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/internal/artifact", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.internalArtifact(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// AR-01: 合法 PNG 上传 → 落盘 + 元数据 + 返回 id; 文件真实存在且字节一致。
func TestArtifactUploadPersistsPNGPostgresOptional(t *testing.T) {
	s, ctx := artifactFixture(t)
	b64 := base64.StdEncoding.EncodeToString(tinyPNG)
	code, out := postArtifact(t, s, `{"task_id":"art-task","intent_id":"i-1","kind":"screenshot","name":"shot-1.png","content_type":"image/png","data_b64":"`+b64+`","meta":{"url":"http://shop.test/admin"}}`)
	if code != 200 {
		t.Fatalf("upload: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("must return artifact id")
	}
	var kind, name, ct, meta string
	var size int
	if err := s.pool.QueryRow(ctx, `SELECT kind, name, content_type, size, meta FROM task_artifacts WHERE id=$1`, id).
		Scan(&kind, &name, &ct, &size, &meta); err != nil {
		t.Fatal(err)
	}
	if kind != "screenshot" || ct != "image/png" || size != len(tinyPNG) {
		t.Fatalf("metadata wrong: %s %s %d", kind, ct, size)
	}
	if !strings.Contains(meta, "shop.test/admin") {
		t.Fatalf("meta must carry page url: %s", meta)
	}
	// 落盘字节一致。
	files, _ := filepath.Glob(filepath.Join(s.cfg.DataDir, "artifacts", "art-task", "*"))
	if len(files) != 1 {
		t.Fatalf("expected exactly 1 persisted file, got %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil || !bytes.Equal(data, tinyPNG) {
		t.Fatalf("persisted bytes differ: %v", err)
	}
}

// AR-02: 非 PNG 内容拒绝(魔数校验) —— 截图通道不是任意文件上传后门。
func TestArtifactRejectsNonPNGPostgresOptional(t *testing.T) {
	s, _ := artifactFixture(t)
	for _, payload := range [][]byte{
		[]byte("#!/bin/sh\necho pwned"),
		[]byte("<html><script>alert(1)</script></html>"),
		{0x00, 0x01, 0x02},
	} {
		b64 := base64.StdEncoding.EncodeToString(payload)
		code, _ := postArtifact(t, s, `{"task_id":"art-task","kind":"screenshot","name":"x.png","content_type":"image/png","data_b64":"`+b64+`"}`)
		if code != 400 {
			t.Errorf("non-PNG must be 400, got %d", code)
		}
	}
	// 坏 base64 同样 400。
	code, _ := postArtifact(t, s, `{"task_id":"art-task","kind":"screenshot","name":"x.png","data_b64":"!!!not-base64!!!"}`)
	if code != 400 {
		t.Errorf("bad base64 must be 400, got %d", code)
	}
}

// AR-03: 超限 413; 文件名穿越被清洗(不得写出 artifacts 目录)。
func TestArtifactLimitsAndPathSafetyPostgresOptional(t *testing.T) {
	s, _ := artifactFixture(t)
	// 超过 2MB: PNG 魔数 + 填充。
	big := append(append([]byte{}, tinyPNG[:8]...), bytes.Repeat([]byte{0x41}, 3<<20)...)
	b64 := base64.StdEncoding.EncodeToString(big)
	code, _ := postArtifact(t, s, `{"task_id":"art-task","kind":"screenshot","name":"big.png","data_b64":"`+b64+`"}`)
	if code != 413 {
		t.Errorf("oversize must be 413, got %d", code)
	}
	// 恶意文件名: 清洗后仍落在 artifacts/<task>/ 内。
	b64ok := base64.StdEncoding.EncodeToString(tinyPNG)
	code, out := postArtifact(t, s, `{"task_id":"art-task","kind":"screenshot","name":"../../evil.png","data_b64":"`+b64ok+`"}`)
	if code != 200 {
		t.Fatalf("sanitized upload should succeed: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	var name string
	_ = s.pool.QueryRow(context.Background(), `SELECT name FROM task_artifacts WHERE id=$1`, id).Scan(&name)
	if strings.Contains(name, "..") || strings.Contains(name, "/") {
		t.Fatalf("filename not sanitized: %q", name)
	}
	// 目录外不得出现任何文件。
	if _, err := os.Stat(filepath.Join(s.cfg.DataDir, "evil.png")); !os.IsNotExist(err) {
		t.Fatal("path traversal escaped the artifacts dir")
	}
}

// AR-04: 读取按任务隔离 —— 正确任务取回字节; 未知 id 404。
func TestArtifactReadIsolationPostgresOptional(t *testing.T) {
	s, _ := artifactFixture(t)
	b64 := base64.StdEncoding.EncodeToString(tinyPNG)
	_, out := postArtifact(t, s, `{"task_id":"art-task","kind":"screenshot","name":"s.png","data_b64":"`+b64+`"}`)
	id, _ := out["id"].(string)
	req := httptest.NewRequest("GET", "/api/tasks/art-task/artifacts/"+id, nil)
	req.SetPathValue("id", "art-task")
	req.SetPathValue("aid", id)
	rec := httptest.NewRecorder()
	s.taskArtifact(rec, req)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), tinyPNG) {
		t.Fatalf("read: code=%d len=%d", rec.Code, rec.Body.Len())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content-type = %q", ct)
	}
	// 未知 id → 404。
	req2 := httptest.NewRequest("GET", "/api/tasks/art-task/artifacts/nope", nil)
	req2.SetPathValue("id", "art-task")
	req2.SetPathValue("aid", "nope")
	rec2 := httptest.NewRecorder()
	s.taskArtifact(rec2, req2)
	if rec2.Code != 404 {
		t.Fatalf("unknown artifact must be 404, got %d", rec2.Code)
	}
	// 跨任务读取 → 404(不泄漏其他任务的证据)。
	req3 := httptest.NewRequest("GET", "/api/tasks/other-task/artifacts/"+id, nil)
	req3.SetPathValue("id", "other-task")
	req3.SetPathValue("aid", id)
	rec3 := httptest.NewRecorder()
	s.taskArtifact(rec3, req3)
	if rec3.Code != 404 {
		t.Fatalf("cross-task read must be 404, got %d", rec3.Code)
	}
}

// AR-05: 报告里 screenshot 资产有 zh/en 标签, meta 渲染出页面 URL。
func TestReportLabelsScreenshotKind(t *testing.T) {
	zh, en := labelsZH, labelsEN
	if kindLabel("screenshot", zh) != "页面截图" {
		t.Errorf("zh label = %q", kindLabel("screenshot", zh))
	}
	if kindLabel("screenshot", en) != "Screenshots" {
		t.Errorf("en label = %q", kindLabel("screenshot", en))
	}
	a := reportAsset{Kind: "screenshot", Value: "art-123", Meta: `{"url":"http://shop.test/admin","artifact":true}`}
	sum := assetMetaSummary(a, zh)
	if !strings.Contains(sum, "shop.test/admin") {
		t.Errorf("meta summary must show page url, got %q", sum)
	}
}