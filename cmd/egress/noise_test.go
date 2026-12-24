package main

// noise_test.go —— Noise Governor 契约(借鉴 ARTEX 三档节流)。
// 立场:
//   - relaxed(默认) = 现行为, 零回归 —— 不限速、不排队、不退避;
//   - moderate/strict 显式选择才生效, 超限排队(不丢请求), 429/503 退避;
//   - 节流是平台约束不是目标防御: 等待诚实标注在留痕里, 不伪造目标响应;
//   - 通用机制: 档位/速率/退避全部参数化, 零靶机特化。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliezhang0216/mr.right/core/scope"
)

// ---------- 档位解析 ----------

func TestParseNoiseProfileDefaultsRelaxed(t *testing.T) {
	for _, raw := range []string{"", "relaxed", "RELAXED", "  relaxed "} {
		p := parseNoiseProfile(raw)
		if p.rpm != 0 || p.concurrency != 0 || p.cooldown != 0 {
			t.Errorf("%q must parse to unlimited relaxed, got %+v", raw, p)
		}
	}
	// 未知档位 fail-safe 到 relaxed(默认档绝不意外收紧), 但必须可识别为非法。
	if noiseProfileValid("bogus") {
		t.Error("validity helper must reject bogus")
	}
	if noiseProfileValid("bogus") || !noiseProfileValid("strict") || !noiseProfileValid("") {
		t.Error("validity: empty/known ok, unknown rejected")
	}
}

func TestNoiseProfileLimits(t *testing.T) {
	m := parseNoiseProfile("moderate")
	if m.rpm != 60 || m.concurrency != 10 || m.cooldown != 10*time.Second {
		t.Errorf("moderate = 60rpm/10conc/10s cooldown, got %+v", m)
	}
	if m.backoff != [3]time.Duration{5 * time.Second, 30 * time.Second, 120 * time.Second} {
		t.Errorf("moderate backoff ladder, got %v", m.backoff)
	}
	s := parseNoiseProfile("strict")
	if s.rpm != 20 || s.concurrency != 3 || s.cooldown != 30*time.Second {
		t.Errorf("strict = 20rpm/3conc/30s cooldown, got %+v", s)
	}
}

// ---------- 准入: 排队不丢 ----------

func noiseTestProxy(profile string) *Proxy {
	p := newTestProxy(nil, []string{"10.0.0.0/8"})
	p.taskScopes[0].noise = profile
	p.noiseOverride = map[string]noiseLimits{}
	return p
}

func TestGovernorRelaxedIsPassthrough(t *testing.T) {
	p := noiseTestProxy("")
	// relaxed: 任意突发全部立即放行, 零等待(现行为不回归)。
	start := time.Now()
	for i := 0; i < 50; i++ {
		if d := p.noiseWait(context.Background(), testCred(), 0); d != 0 {
			t.Fatalf("relaxed must never throttle, waited %v", d)
		}
		p.noiseDone(testCred())
	}
	if el := time.Since(start); el > 200*time.Millisecond {
		t.Fatalf("relaxed burst took %v — must be passthrough", el)
	}
}

func TestGovernorQueuesNotDrops(t *testing.T) {
	p := noiseTestProxy("moderate")
	p.noiseOverride[testTaskID] = noiseLimits{rpm: 6000, concurrency: 2} // 10ms 间隔, 并发 2
	ctx := context.Background()
	var admitted atomic.Int32
	done := make(chan struct{})
	for i := 0; i < 6; i++ {
		go func() {
			p.noiseWait(ctx, testCred(), 0)
			admitted.Add(1)
			time.Sleep(30 * time.Millisecond)
			p.noiseDone(testCred())
			done <- struct{}{}
		}()
	}
	for i := 0; i < 6; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("queued request was dropped or starved")
		}
	}
	if admitted.Load() != 6 {
		t.Fatalf("all 6 requests must eventually be admitted, got %d", admitted.Load())
	}
}

func TestGovernorConcurrencyCap(t *testing.T) {
	p := noiseTestProxy("strict")
	p.noiseOverride[testTaskID] = noiseLimits{rpm: 60000, concurrency: 2}
	ctx := context.Background()
	p.noiseWait(ctx, testCred(), 0)
	p.noiseWait(ctx, testCred(), 0)
	// 第三个必须等: 短超时 ctx 内拿不到准入。
	short, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	if d := p.noiseWait(short, testCred(), 0); d == 0 {
		t.Fatal("third concurrent request must queue at cap=2")
	}
	p.noiseDone(testCred())
	// 释放一个后, 排队者拿到准入。
	if d := p.noiseWait(ctx, testCred(), 0); d < 0 {
		t.Fatal("after release the waiter must be admitted")
	}
	p.noiseDone(testCred())
	p.noiseDone(testCred())
}

func TestGovernorRateSpacing(t *testing.T) {
	p := noiseTestProxy("moderate")
	p.noiseOverride[testTaskID] = noiseLimits{rpm: 1200, concurrency: 10} // 50ms 最小间隔
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 4; i++ {
		p.noiseWait(ctx, testCred(), 0)
		p.noiseDone(testCred())
	}
	// 4 个请求至少 3 个间隔 ≈ 150ms; 立即全过 = 限速没生效。
	if el := time.Since(start); el < 120*time.Millisecond {
		t.Fatalf("rate spacing not enforced: 4 requests in %v", el)
	}
}

// ---------- 429/503 退避 ----------

func TestGovernorBackoffLadderAndCooldown(t *testing.T) {
	p := noiseTestProxy("moderate")
	cred := testCred()
	for i, want := range []time.Duration{5 * time.Second, 30 * time.Second, 120 * time.Second} {
		p.noiseFeedback(cred, 429)
		g := p.noiseState(cred.taskID)
		if g == nil || time.Until(g.notBefore) < want-time.Second || time.Until(g.notBefore) > want+time.Second {
			t.Fatalf("strike %d: cooldown ≈ %v, got %+v", i+1, want, g)
		}
		if g.strikes != i+1 {
			t.Fatalf("strike count %d, got %d", i+1, g.strikes)
		}
	}
	// 阶梯封顶: 第 4 次仍 120s, 不无限增长。
	p.noiseFeedback(cred, 503)
	g := p.noiseState(cred.taskID)
	if time.Until(g.notBefore) > 121*time.Second {
		t.Fatalf("backoff must cap at ladder top, got %v", time.Until(g.notBefore))
	}
	// 2xx 重置打击(目标恢复, 阶梯从头再来); 其他 4xx(403/404)是目标防御
	// 信号, 不触发平台退避也不重置 —— 那是测试结论的一部分。
	p.noiseFeedback(cred, 200)
	if g := p.noiseState(cred.taskID); g.strikes != 0 {
		t.Fatalf("2xx must reset strikes (target recovered), got %d", g.strikes)
	}
	p.noiseFeedback(cred, 429) // 重新积累到 1
	for _, code := range []int{302, 403, 404} {
		before := p.noiseState(cred.taskID).strikes
		p.noiseFeedback(cred, code)
		if p.noiseState(cred.taskID).strikes != before {
			t.Fatalf("code %d must not count as a throttle strike", code)
		}
	}
}

func TestGovernorRelaxedIgnoresFeedback(t *testing.T) {
	p := noiseTestProxy("")
	p.noiseFeedback(testCred(), 429)
	if g := p.noiseState(testTaskID); g != nil && !g.notBefore.IsZero() {
		t.Fatal("relaxed must not enter cooldown (current behavior preserved)")
	}
	if d := p.noiseWait(context.Background(), testCred(), 429); d != 0 {
		t.Fatalf("relaxed wait must stay 0 even after 429, got %v", d)
	}
}

func TestGovernorCooldownBlocksAdmission(t *testing.T) {
	p := noiseTestProxy("strict")
	p.noiseFeedback(testCred(), 429) // strict 首档 5s
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if d := p.noiseWait(short, testCred(), 0); d == 0 {
		t.Fatal("cooldown must block admission")
	}
}

// ---------- HTTP 面集成: 429 排队后真实转发, 不伪造响应 ----------

func TestHandleHTTPThrottledRequestStillForwarded(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
		w.Write([]byte("real-target-response"))
	}))
	defer upstream.Close()
	uhost := strings.TrimPrefix(upstream.URL, "http://")

	reports := make(chan trafficReport, 16)
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rep trafficReport
		_ = json.NewDecoder(r.Body).Decode(&rep)
		reports <- rep
		w.WriteHeader(200)
	}))
	defer rs.Close()

	p := noiseTestProxy("moderate")
	p.cfg.server = rs.URL
	p.cfg.reportTok = strings.Repeat("r", 40)
	p.reportClient = rs.Client()
	p.taskScopes = []taskScope{{taskID: testTaskID, entries: scope.Parse([]string{uhost}), noise: "moderate"}}
	p.noiseOverride[testTaskID] = noiseLimits{rpm: 6000, concurrency: 10} // 10ms 间隔

	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(testTaskID+":"+testToken))
	do := func() *http.Response {
		req, _ := http.NewRequest("GET", "http://"+uhost+"/probe", nil)
		req.Header.Set("Proxy-Authorization", basic)
		rec := httptest.NewRecorder()
		p.handleHTTP(rec, req)
		return rec.Result()
	}
	r1 := do()
	b1, _ := io.ReadAll(r1.Body)
	if r1.StatusCode != 200 || string(b1) != "real-target-response" {
		t.Fatalf("first request must pass through, got %d %q", r1.StatusCode, b1)
	}
	start := time.Now()
	r2 := do()
	b2, _ := io.ReadAll(r2.Body)
	el := time.Since(start)
	if r2.StatusCode != 200 || string(b2) != "real-target-response" {
		t.Fatalf("throttled request must be QUEUED then forwarded, got %d %q", r2.StatusCode, b2)
	}
	if el < 5*time.Millisecond {
		t.Fatalf("second request should have waited for spacing, took %v", el)
	}
	if hits.Load() != 2 {
		t.Fatalf("both requests must reach the real target, hits=%d", hits.Load())
	}
	// 留痕诚实: 第二条带节流等待标注, 不是 denied。
	var sawThrottle bool
	for i := 0; i < 2; i++ {
		select {
		case rep := <-reports:
			if rep.ThrottleWaitMs > 0 {
				sawThrottle = true
				if rep.Denied {
					t.Fatal("throttled-but-forwarded traffic must not be marked denied")
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing traffic report")
		}
	}
	if !sawThrottle {
		t.Fatal("queued wait must be honestly annotated in the traffic log")
	}
}

func TestHandleHTTPUnauthenticatedNeverThrottled(t *testing.T) {
	// 无身份请求走 407 原路径 —— governor 不得改变未认证语义。
	p := noiseTestProxy("strict")
	req, _ := http.NewRequest("GET", "http://10.1.2.3:80/x", nil)
	rec := httptest.NewRecorder()
	p.handleHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated must stay 407, got %d", rec.Code)
	}
}

// ---------- scope 下发携带档位 ----------

func TestScopesCarryNoiseProfile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tasks":[{"task_id":"t-1","scope":["10.0.0.0/8"],"noise":"strict"}]}`)
	}))
	defer srv.Close()
	p := &Proxy{cfg: config{server: srv.URL, internalTok: testToken, cacheTTL: time.Hour}, reportClient: srv.Client()}
	tasks, err := p.fetchScopes()
	if err != nil || len(tasks) != 1 || tasks[0].Noise != "strict" {
		t.Fatalf("fetchScopes must carry noise profile: %+v err=%v", tasks, err)
	}
	p.scopes()
	p.scopeMu.RLock()
	defer p.scopeMu.RUnlock()
	if len(p.taskScopes) != 1 || p.taskScopes[0].noise != "strict" {
		t.Fatalf("taskScopes must store noise: %+v", p.taskScopes)
	}
}
