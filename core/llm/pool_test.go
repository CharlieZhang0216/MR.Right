package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ★ P2-6: 多模型池 + 熔断。
//
// 为什么需要: 单 provider 时一次 401(密钥失效) / 402(余额耗尽) 会让整轮任务
// 直接失败, 而这两类错误**重试永远不会好**。同时 429/5xx 是瞬态的, 换一家
// 往往立刻可用。把这两类混为一谈的代价: 要么白等重试, 要么把可恢复的抖动
// 当成致命错误放弃任务。
//
// 契约:
//   - 硬失败(401/402/403/404): 不重试, 首触即熔断该 profile 并冷却, 立刻换下一个;
//   - 瞬态(429/5xx/网络): 本 profile 内退避重试, 用尽再换;
//   - 400(请求本身有问题): 换模型也没用, 直接失败, **不熔断**(否则一次坏提示词
//     会把整个池打死);
//   - ctx 取消/超时: 立刻返回, 不切换 —— 用户主动停的任务不该被池"救活";
//   - 冷却中的 profile 跳过; 全部冷却时 fail-closed 报错, 不静默放行;
//   - 成功即复位该 profile 的失败计数。
func TestClassifyFailureSeparatesFatalFromTransient(t *testing.T) {
	cases := []struct {
		code int
		want failureKind
	}{
		{401, failureFatal}, {402, failureFatal}, {403, failureFatal}, {404, failureFatal},
		{429, failureTransient}, {500, failureTransient}, {502, failureTransient},
		{503, failureTransient}, {504, failureTransient},
		{400, failureRequest}, {413, failureRequest}, {422, failureRequest},
		{200, failureNone},
	}
	for _, c := range cases {
		if got := classifyStatus(c.code); got != c.want {
			t.Errorf("status %d: want %v, got %v", c.code, c.want, got)
		}
	}
	// ctx 取消必须独立成类: 它既不是 provider 的错, 也不该触发切换。
	if classifyError(context.Canceled) != failureCanceled {
		t.Error("context.Canceled must be its own class")
	}
	if classifyError(context.DeadlineExceeded) != failureCanceled {
		t.Error("deadline must be its own class")
	}
	if classifyError(fmt.Errorf("wrapped: %w", context.Canceled)) != failureCanceled {
		t.Error("wrapped cancellation must still be recognised")
	}
	// 网络错误是瞬态(可换家), 不是请求错误。
	if classifyError(errors.New("dial tcp: connection refused")) != failureTransient {
		t.Error("network error must be transient")
	}
}

// poolServer 造一个按调用次数返回指定状态码的假 provider。
func poolServer(t *testing.T, codes []int, hits *int32) *httptest.Server {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		if hits != nil {
			atomic.AddInt32(hits, 1)
		}
		code := 200
		if int(i) <= len(codes) {
			code = codes[int(i)-1]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code == 200 {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2},"model":"m"}`)
			return
		}
		fmt.Fprintf(w, `{"error":{"message":"synthetic %d"}}`, code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func profileOf(name, url string) Profile {
	return Profile{ID: name, Name: name, BaseURL: url, APIKey: "k", Model: "m"}
}

// 401 首触即熔断并立刻换下一家 —— 不做无谓重试。
func TestPoolFailsOverOnFatalWithoutRetrying(t *testing.T) {
	var badHits, goodHits int32
	bad := poolServer(t, []int{401}, &badHits)
	good := poolServer(t, nil, &goodHits)
	p := NewPool([]Profile{profileOf("bad", bad.URL), profileOf("good", good.URL)}, PoolOptions{})
	resp, err := p.Complete(context.Background(), "sys", []Message{{Role: "user", Content: "hi"}}, 100)
	if err != nil {
		t.Fatalf("pool must fail over to the healthy profile: %v", err)
	}
	if resp.Text != "ok" {
		t.Errorf("unexpected text %q", resp.Text)
	}
	if resp.ProfileID != "good" {
		t.Errorf("response must record which profile served it, got %q", resp.ProfileID)
	}
	if badHits != 1 {
		t.Errorf("fatal failure must NOT be retried on the same profile, hits=%d", badHits)
	}
	st := p.Health()
	if !st["bad"].Open {
		t.Error("fatal failure must open the breaker immediately")
	}
	if st["good"].Open {
		t.Error("healthy profile must stay closed")
	}
}

// 熔断后冷却期内不再打扰坏 profile。
func TestPoolSkipsProfileWhileCoolingDown(t *testing.T) {
	var badHits, goodHits int32
	bad := poolServer(t, []int{403}, &badHits)
	good := poolServer(t, nil, &goodHits)
	p := NewPool([]Profile{profileOf("bad", bad.URL), profileOf("good", good.URL)},
		PoolOptions{Cooldown: time.Hour})
	for i := 0; i < 3; i++ {
		if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if badHits != 1 {
		t.Errorf("cooling profile must be skipped, hits=%d", badHits)
	}
	if goodHits != 3 {
		t.Errorf("healthy profile should serve all calls, hits=%d", goodHits)
	}
}

// 全部熔断时 fail-closed: 明确报错, 不静默返回空结果。
func TestPoolFailsClosedWhenAllProfilesAreOpen(t *testing.T) {
	var hits int32
	bad := poolServer(t, []int{402, 402}, &hits)
	p := NewPool([]Profile{profileOf("a", bad.URL)}, PoolOptions{Cooldown: time.Hour})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100); err == nil {
		t.Fatal("first call must fail (balance exhausted)")
	}
	_, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100)
	if err == nil {
		t.Fatal("all-open pool must return an error, never a silent empty result")
	}
	if !strings.Contains(err.Error(), "cooling") && !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("error must explain the pool state, got %v", err)
	}
	if hits != 1 {
		t.Errorf("must not keep hammering an open profile, hits=%d", hits)
	}
}

// 400 是请求本身的问题: 换模型没用, 且不得熔断(否则一次坏提示词打死整池)。
func TestPoolDoesNotFailOverOrTripOnRequestError(t *testing.T) {
	var aHits, bHits int32
	a := poolServer(t, []int{400}, &aHits)
	b := poolServer(t, nil, &bHits)
	p := NewPool([]Profile{profileOf("a", a.URL), profileOf("b", b.URL)}, PoolOptions{})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100); err == nil {
		t.Fatal("400 must surface as an error")
	}
	if bHits != 0 {
		t.Errorf("a bad request must not be retried on another model, hits=%d", bHits)
	}
	if p.Health()["a"].Open {
		t.Error("a 400 must not trip the breaker — the profile itself is fine")
	}
}

// ctx 取消立刻返回, 不切换 —— 用户停掉的任务不该被池救活。
func TestPoolStopsOnContextCancellation(t *testing.T) {
	var aHits, bHits int32
	a := poolServer(t, []int{500, 500, 500, 500}, &aHits)
	b := poolServer(t, nil, &bHits)
	p := NewPool([]Profile{profileOf("a", a.URL), profileOf("b", b.URL)}, PoolOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Complete(ctx, "", []Message{{Role: "user", Content: "hi"}}, 100)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation must propagate, got %v", err)
	}
	if bHits != 0 {
		t.Errorf("cancelled call must not fail over, hits=%d", bHits)
	}
}

// 瞬态错误先在本 profile 内重试, 用尽才换家。
func TestPoolRetriesTransientBeforeFailingOver(t *testing.T) {
	var aHits, bHits int32
	a := poolServer(t, []int{429, 503, 500, 500}, &aHits)
	b := poolServer(t, nil, &bHits)
	p := NewPool([]Profile{profileOf("a", a.URL), profileOf("b", b.URL)},
		PoolOptions{MaxAttempts: 2, Backoff: time.Millisecond})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100); err != nil {
		t.Fatalf("must eventually succeed on b: %v", err)
	}
	if aHits != 2 {
		t.Errorf("transient errors deserve %d in-profile attempts, got %d", 2, aHits)
	}
	if bHits != 1 {
		t.Errorf("failover should happen once, hits=%d", bHits)
	}
	// 瞬态用尽只算一次失败, 不该像硬失败那样首触即断。
	if p.Health()["a"].Open {
		t.Error("a single exhausted transient burst must not open the breaker on first touch")
	}
}

// 成功复位失败计数: 抖动一次不该永久拉黑。
func TestPoolSuccessResetsFailureState(t *testing.T) {
	var hits int32
	srv := poolServer(t, []int{500, 200}, &hits)
	p := NewPool([]Profile{profileOf("a", srv.URL)}, PoolOptions{MaxAttempts: 3, Backoff: time.Millisecond})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 100); err != nil {
		t.Fatalf("retry should succeed: %v", err)
	}
	st := p.Health()["a"]
	if st.Open || st.Failures != 0 {
		t.Errorf("success must reset the profile state, got %+v", st)
	}
	if st.LastOK.IsZero() {
		t.Error("last success must be recorded for the health UI")
	}
}

// 空池必须显式报错, 不能假装成功。
func TestPoolRejectsEmptyConfiguration(t *testing.T) {
	p := NewPool(nil, PoolOptions{})
	if _, err := p.Complete(context.Background(), "", nil, 100); err == nil {
		t.Fatal("empty pool must error")
	}
}

// 并发调用不得竞态(-race 下运行)。
func TestPoolHealthIsConcurrencySafe(t *testing.T) {
	var hits int32
	srv := poolServer(t, nil, &hits)
	p := NewPool([]Profile{profileOf("a", srv.URL)}, PoolOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 50)
			_ = p.Health()
		}()
	}
	wg.Wait()
	if hits != 12 {
		t.Errorf("all concurrent calls should be served, hits=%d", hits)
	}
}

// 健康快照不得泄露密钥。
func TestPoolHealthNeverLeaksCredentials(t *testing.T) {
	srv := poolServer(t, nil, nil)
	p := NewPool([]Profile{{ID: "a", Name: "primary", BaseURL: srv.URL, APIKey: "sk-super-secret-key", Model: "m"}}, PoolOptions{})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 50); err != nil {
		t.Fatal(err)
	}
	dump := fmt.Sprintf("%+v", p.Health())
	if strings.Contains(dump, "super-secret") {
		t.Error("health snapshot must never expose the API key")
	}
}

// ★ 2026-11-30 推理档位契约: 长思考模型默认 effort 会把输出额度全部吃掉
// (v4-pro 实测 worker 提示词 reasoning 2 万字符, content 为空 finish=length)。
// 档位必须逐请求透传到 provider(reasoning_effort 字段), 且每 profile 独立 ——
// 主/备模型可以不同档。空档不发送字段(provider 默认), 不认识该字段的网关
// 忽略即可, 无兼容风险。
func TestReasoningEffortIsSentPerProfile(t *testing.T) {
	var gotLow, gotHigh, gotAbsent string
	mk := func(dst *string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				ReasoningEffort string `json:"reasoning_effort"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			*dst = body.ReasoningEffort
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1},"model":"m"}`)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	low := mk(&gotLow)
	plain := mk(&gotAbsent)
	pLow := Profile{ID: "low", Name: "low", BaseURL: low.URL, APIKey: "k", Model: "m", ReasoningEffort: "low"}
	pPlain := Profile{ID: "plain", Name: "plain", BaseURL: plain.URL, APIKey: "k", Model: "m"}
	// 池内两个 profile 档位不同: 各自请求必须带各自的档位。
	p := NewPool([]Profile{pLow, pPlain}, PoolOptions{})
	if _, err := p.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 50); err != nil {
		t.Fatal(err)
	}
	if gotLow != "low" {
		t.Errorf("profile with effort=low must send reasoning_effort=low, got %q", gotLow)
	}
	if gotAbsent != "" {
		t.Errorf("profile without effort must NOT send the field, got %q", gotAbsent)
	}
	_ = gotHigh
	// 单 provider 路径同样透传。
	var direct string
	srv := mk(&direct)
	prov := New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m", ReasoningEffort: "high"})
	if _, err := prov.Complete(context.Background(), "", []Message{{Role: "user", Content: "hi"}}, 50); err != nil {
		t.Fatal(err)
	}
	if direct != "high" {
		t.Errorf("direct provider must send its configured effort, got %q", direct)
	}
}
