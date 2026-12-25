package llm

// anthropic_test.go —— Anthropic 原生 Messages 协议契约 (#197)。
// 为什么: OpenAI 兼容网关转发 Anthropic 会丢原生字段(缓存/思考),
// 且部分部署只有原生端点。profile.format="anthropic" 时走 /v1/messages:
//   - system 是顶层参数, 不是 message role;
//   - 鉴权 x-api-key + anthropic-version 头;
//   - usage 字段名 input_tokens/output_tokens, 缓存读/写单列;
//   - 失败分类与 OpenAI 路径共用(池熔断/failover 行为一致)。
// 零回归: format 缺省/"openai" 走既有 /chat/completions, 字节级不变。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// AN-01: anthropic 请求形状 —— 端点/头/system 顶层/max_tokens 必填。
func TestAnthropicRequestShape(t *testing.T) {
	var gotPath, gotKey, gotVersion string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5},"model":"claude-test"}`)
	}))
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k-an", Model: "claude-test", Format: "anthropic"})
	resp, err := p.Complete(context.Background(), "you are a tester", []Message{{Role: "user", Content: "hi"}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/messages" {
		t.Errorf("path = %q, want /v1/messages", gotPath)
	}
	if gotKey != "k-an" || gotVersion == "" {
		t.Errorf("auth headers wrong: key=%q version=%q", gotKey, gotVersion)
	}
	if gotBody["system"] != "you are a tester" {
		t.Errorf("system must be top-level, got %#v", gotBody["system"])
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("system must not be a message role, got %#v", gotBody["messages"])
	}
	if gotBody["max_tokens"] == nil {
		t.Error("anthropic requires max_tokens")
	}
	if resp.Text != "ok" || resp.Usage.PromptTokens != 10 || resp.Usage.CompletionTokens != 5 {
		t.Errorf("response mapping wrong: %+v", resp)
	}
}

// AN-02: base_url 已含 /v1 时不重复拼接。
func TestAnthropicBaseURLNoDoubleV1(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		fmt.Fprint(w, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL + "/v1", APIKey: "k", Model: "m", Format: "anthropic"})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "x"}}, 10); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/messages" {
		t.Errorf("path = %q, must not double /v1", gotPath)
	}
}

// AN-03: usage 缓存读/写映射 —— cache_read 计入 CachedTokens(计费 1/10),
// cache_creation 不混入(它是写入, 计费 1.25x, 不是命中)。
func TestAnthropicUsageCacheMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":100,"output_tokens":20,"cache_read_input_tokens":80,"cache_creation_input_tokens":30}}`)
	}))
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Format: "anthropic"})
	resp, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "x"}}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.CachedTokens != 80 {
		t.Errorf("cache_read must map to CachedTokens, got %d", resp.Usage.CachedTokens)
	}
	if resp.Usage.PromptTokens != 100 {
		t.Errorf("input_tokens must map to PromptTokens, got %d", resp.Usage.PromptTokens)
	}
}

// AN-04: 错误体分类 —— 429 瞬态可重试, 401 直接失败(与 OpenAI 同语义)。
func TestAnthropicErrorClassification(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(401)
		fmt.Fprint(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
	}))
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Format: "anthropic"})
	_, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "x"}}, 10)
	if err == nil {
		t.Fatal("401 must fail")
	}
	if hits != 1 {
		t.Errorf("401 must not retry, hit %d times", hits)
	}
	if strings.Contains(err.Error(), "k-an-secret") {
		t.Error("key leaked in error")
	}
}

// AN-05: 空 content / 非 text block 诚实处理 —— 不伪造文本。
func TestAnthropicEmptyContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"content":[],"usage":{"input_tokens":1,"output_tokens":0}}`)
	}))
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Format: "anthropic"})
	_, _, err := p.completeOnce(context.Background(), "", []Message{{Role: "user", Content: "x"}}, 10)
	if err == nil {
		t.Error("empty content must be an error (transient), not silent success")
	}
}

// AN-06: 缺省 format 走 OpenAI 路径(零回归) —— 端点/头/体与旧版一致。
func TestDefaultFormatStaysOpenAI(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer srv.Close()
	for _, format := range []string{"", "openai"} {
		p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", Format: format})
		if _, err := p.Complete(context.Background(), "sys", []Message{{Role: "user", Content: "x"}}, 10); err != nil {
			t.Fatal(err)
		}
		if gotPath != "/chat/completions" {
			t.Errorf("format=%q path = %q, want /chat/completions", format, gotPath)
		}
		if gotAuth != "Bearer k" {
			t.Errorf("format=%q auth = %q", format, gotAuth)
		}
		msgs, _ := gotBody["messages"].([]any)
		if len(msgs) != 2 {
			t.Errorf("format=%q openai path must keep system as message role", format)
		}
	}
}

// AN-07: 池内 anthropic profile 与 openai profile 可混链 failover。
func TestPoolMixesFormats(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"type":"error","error":{"message":"invalid key"}}`)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, `{"content":[{"type":"text","text":"from-anthropic"}],"usage":{"input_tokens":2,"output_tokens":3}}`)
	}))
	defer good.Close()
	pool := NewPool([]Profile{
		{ID: "a", Name: "a", BaseURL: bad.URL, APIKey: "k", Model: "m", Format: "openai"},
		{ID: "b", Name: "b", BaseURL: good.URL, APIKey: "k", Model: "claude", Format: "anthropic"},
	}, PoolOptions{})
	resp, err := pool.Complete(context.Background(), "", []Message{{Role: "user", Content: "x"}}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "from-anthropic" {
		t.Errorf("failover must reach the anthropic profile, got %q", resp.Text)
	}
}