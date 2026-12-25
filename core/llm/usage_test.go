package llm

// usage_test.go —— cached_tokens 记账契约(2026-12-25, 借鉴 ARTEX Recording)。
// OpenAI 兼容网关在 usage.prompt_tokens_details.cached_tokens 回传命中
// 缓存的 prompt token 数(成本约为常规 1/10)。计量必须把它单独记账,
// 否则成本归因把缓存命中当全价, 客户账单失真。
// 契约: 有 details 取 cached; 无 details 归零(不编造); 越界(>prompt)钳制。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func usageServer(t *testing.T, usageJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"model":"m-test","usage":` + usageJSON + `}`))
	}))
}

func TestUsageParsesCachedTokens(t *testing.T) {
	srv := usageServer(t, `{"prompt_tokens":1000,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":800}}`)
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m"})
	resp, err := p.Complete(context.Background(), "sys", []Message{{Role: "user", Content: "hi"}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.PromptTokens != 1000 || resp.Usage.CompletionTokens != 50 {
		t.Fatalf("base usage wrong: %+v", resp.Usage)
	}
	if resp.Usage.CachedTokens != 800 {
		t.Fatalf("cached_tokens must be parsed, got %d", resp.Usage.CachedTokens)
	}
}

func TestUsageCachedDefaultsZeroWhenAbsent(t *testing.T) {
	srv := usageServer(t, `{"prompt_tokens":100,"completion_tokens":10}`)
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m"})
	resp, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.CachedTokens != 0 {
		t.Fatalf("absent details must yield 0, got %d", resp.Usage.CachedTokens)
	}
}

func TestUsageCachedClampedToPrompt(t *testing.T) {
	// 脏网关回传 cached > prompt: 钳制到 prompt, 不让成本归因出负数。
	srv := usageServer(t, `{"prompt_tokens":100,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":500}}`)
	defer srv.Close()
	p := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m"})
	resp, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.CachedTokens != 100 {
		t.Fatalf("cached must clamp to prompt_tokens, got %d", resp.Usage.CachedTokens)
	}
}