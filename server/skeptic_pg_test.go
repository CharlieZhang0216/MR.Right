package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// ★ Skeptic handler 契约(隔离 PG + 真实 egress 代理 + fake 目标)。
//
// 锁死七条接线:
//  1. 三关裁决落库(skeptic_verdict/reason/probes/at), 绝不改写人工 status;
//  2. 重放必须经 egress 代理(任务身份凭据) —— 测试用真代理+真 scope 缓存,
//     越界目标在网络层被拦, 裁决 needs_human 而非 verified_fp;
//  3. 无绑定证据 / 证据无 URL → 409 诚实拒绝, 不编造重放;
//  4. 目标不可达 → needs_human(没测成 ≠ 安全);
//  5. 写请求重放走既有审批语义: deny 规则拦下 → needs_human + 留痕,
//     任务预授权只豁免内置写审批(与 runner 同口径, 不另开豁免);
//  6. API 走 JWT; 裁决历史可查;
//  7. 振荡(tp/fp 交替)不自动定案 → oscillating。

// skepticFixture: PG + 任务/finding/traffic 种子 + 真 egress 代理。
// 代理 scope 缓存指向 fake 目标 host, 重放流量真实过代理(留痕可查)。
func skepticFixture(t *testing.T) (*Server, context.Context, *httptest.Server) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	// fake 目标先起: 任务 scope 按实际 host:port 填写(端口约束与生产同语义)。
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "id=2") {
			fmt.Fprint(w, `{"balance":-500,"owner":"victim-account-77"}`)
			return
		}
		fmt.Fprint(w, `{"balance":100,"owner":"self"}`)
	}))
	t.Cleanup(target.Close)
	tu, _ := url.Parse(target.URL)
	scopeB, _ := json.Marshal([]string{tu.Host})
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES('sk-task','synthetic','done',$1)`, scopeB); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO findings(id,task_id,title,severity,evidence,status) VALUES
		  ('sk-f1','sk-task','idor on user profile','high','GET /api/user?id=2 -> 200 victim-account-77','open')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,req_body,resp_body,source) VALUES
		  (501,'sk-task',$1,'GET',$2,200,'','{"balance":-500,"owner":"victim-account-77"}','egress')`,
		tu.Host, target.URL+"/api/user?id=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO finding_traffic_bindings(finding_id,traffic_id,role,position) VALUES('sk-f1',501,'proof',0)`); err != nil {
		t.Fatal(err)
	}
	// 真 egress 代理: 预填 scope 缓存(与 cmd/egress 测试同范式), 目标 host 在 scope 内。
	proxy := newSkepticTestProxy(t, s, tu.Host)
	s.skepticProxyURL = proxy.URL
	return s, ctx, target
}

// newSkepticTestProxy: 进程内真代理 —— 与 cmd/egress handleHTTP 同语义
// (任务凭据 → scope 白名单 → 转发 → 上报留痕), 上报直连本测试 Server 的
// internalTraffic(同一 PG)。不 mock 网络层: 越界拒绝是真实判定。
func newSkepticTestProxy(t *testing.T, s *Server, allowedHost string) *httptest.Server {
	t.Helper()
	const tok = "sk-internal-token-0123456789abcdef0123456789abcdef"
	s.cfg.InternalToken = tok
	s.cfg.EgressToken = "sk-egress-token-0123456789abcdef0123456789abcdef"
	p := &skepticTestProxy{tok: tok, allowed: allowedHost, s: s}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv
}

type skepticTestProxy struct {
	tok     string
	allowed string
	s       *Server
}

func skepticProxyBasic(h string) (user, pass string, ok bool) {
	const prefix = "Basic "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	i := bytes.IndexByte(raw, ':')
	if i <= 0 {
		return "", "", false
	}
	return string(raw[:i]), string(raw[i+1:]), true
}

func (p *skepticTestProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 与 cmd/egress credFromBasic 同语义: 代理凭据在 Proxy-Authorization,
	// 不是 Authorization(r.BasicAuth 读的是后者, 用错会全拒)。
	user, pass, ok := skepticProxyBasic(r.Header.Get("Proxy-Authorization"))
	if !ok || pass != p.tok || user == "" {
		http.Error(w, "407 proxy credentials required", http.StatusProxyAuthRequired)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "not a proxy request", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := r.URL.Port()
	if port == "" {
		if r.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	hp := net.JoinHostPort(host, port)
	// allowed 可能是 host 或 host:port(与 scope 条目端口约束同语义)。
	ah, ap, _ := net.SplitHostPort(p.allowed)
	if ah == "" {
		ah = p.allowed
	}
	match := host == ah || strings.HasSuffix(host, "."+ah)
	if match && ap != "" && ap != port {
		match = false
	}
	if !match {
		// 与生产 egress 同语义: 越界拒绝 + 留痕(denied)。
		p.report(r, user, hp, 0, true, "out of task scope")
		http.Error(w, "403 blocked by egress policy: out of task scope", http.StatusForbidden)
		return
	}
	body, _ := io.ReadAll(r.Body)
	out, _ := http.NewRequest(r.Method, r.URL.String(), bytes.NewReader(body))
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	resp, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(out)
	if err != nil {
		p.report(r, user, hp, 0, false, "")
		http.Error(w, "egress upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	p.reportBody(r, user, hp, resp.StatusCode, body, rb)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(rb)
}

func (p *skepticTestProxy) report(r *http.Request, taskID, host string, code int, denied bool, reason string) {
	rep := map[string]any{
		"task_id": taskID, "host": host, "method": r.Method, "url": r.URL.String(),
		"status_code": code, "denied": denied, "deny_reason": reason,
	}
	b, _ := json.Marshal(rep)
	req := httptest.NewRequest("POST", "/api/internal/traffic", bytes.NewReader(b))
	req.Header.Set("X-Internal-Token", p.s.cfg.EgressToken)
	rec := httptest.NewRecorder()
	p.s.internalTraffic(rec, req)
}

func (p *skepticTestProxy) reportBody(r *http.Request, taskID, host string, code int, reqBody, respBody []byte) {
	rep := map[string]any{
		"task_id": taskID, "host": host, "method": r.Method, "url": r.URL.String(),
		"status_code": code, "req_body": string(reqBody), "resp_body": string(respBody),
	}
	b, _ := json.Marshal(rep)
	req := httptest.NewRequest("POST", "/api/internal/traffic", bytes.NewReader(b))
	req.Header.Set("X-Internal-Token", p.s.cfg.EgressToken)
	rec := httptest.NewRecorder()
	p.s.internalTraffic(rec, req)
}

func postSkeptic(t *testing.T, s *Server, fid, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/findings/"+fid+"/skeptic", strings.NewReader(body))
	req.SetPathValue("id", fid)
	rec := httptest.NewRecorder()
	s.skepticVerify(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func skepticVerdictOf(t *testing.T, s *Server, ctx context.Context, fid string) (verdict, reason, status string) {
	t.Helper()
	if err := s.pool.QueryRow(ctx,
		`SELECT coalesce(skeptic_verdict,''), coalesce(skeptic_reason,''), status FROM findings WHERE id=$1`, fid).
		Scan(&verdict, &reason, &status); err != nil {
		t.Fatal(err)
	}
	return
}

// 正常路径: 攻击重放×2 阳性 + 对照干净 → verified_tp; 人工 status 不动;
// 重放流量真实过 egress 留痕(source=egress, 归属本任务)。
func TestSkepticVerifiedTPPostgresOptional(t *testing.T) {
	s, ctx, target := skepticFixture(t)
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 {
		t.Fatalf("skeptic must run, got %d %v", code, out)
	}
	if out["verdict"] != "verified_tp" {
		t.Fatalf("attack reproduces + control clean must be verified_tp, got %v", out)
	}
	v, reason, status := skepticVerdictOf(t, s, ctx, "sk-f1")
	if v != "verified_tp" || reason == "" {
		t.Errorf("verdict must persist with reason, got %q %q", v, reason)
	}
	if status != "open" {
		t.Errorf("skeptic must never touch human adjudication status, got %q", status)
	}
	// 重放留痕: 代理上报的 traffic 必须归属本任务(独立证据, 可审计)。
	// bigserial 从 1 起, 显式插入的 501 不抬序列 —— 用 created_at 区分种子与重放。
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id='sk-task' AND id<>501 AND url LIKE '%/api/user%'`).Scan(&n)
	if n < 3 { // confirm×2 + control×1
		t.Errorf("replay traffic must be captured via egress (>=3 records), got %d", n)
	}
	_ = target
}

// 信号消失: 目标已修复(id=2 也回干净响应) → verified_fp。
func TestSkepticVerifiedFPWhenSignalGonePostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	// 覆盖 fake 目标行为: 全部回干净响应(修复后场景)。
	fixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"balance":100,"owner":"self"}`)
	}))
	defer fixed.Close()
	fu, _ := url.Parse(fixed.URL)
	if _, err := s.pool.Exec(ctx, `UPDATE traffic SET host=$1, url=$2 WHERE id=501`, fu.Host, fixed.URL+"/api/user?id=2"); err != nil {
		t.Fatal(err)
	}
	s.skepticProxyURL = newSkepticTestProxy(t, s, fu.Host).URL
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 || out["verdict"] != "verified_fp" {
		t.Fatalf("signal gone on replay must be verified_fp, got %d %v", code, out)
	}
	if _, _, status := skepticVerdictOf(t, s, ctx, "sk-f1"); status != "open" {
		t.Errorf("human status must stay open, got %q", status)
	}
}

// 无绑定证据 → 409, 不编造重放。
func TestSkepticRequiresEvidencePostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO findings(id,task_id,title,severity) VALUES('sk-bare','sk-task','no evidence','high')`); err != nil {
		t.Fatal(err)
	}
	code, out := postSkeptic(t, s, "sk-bare", `{}`)
	if code != 409 {
		t.Fatalf("finding without bound evidence must be 409, got %d %v", code, out)
	}
}

// 目标不可达 → needs_human(没测成 ≠ 安全), 不是 verified_fp。
func TestSkepticUnreachableIsNeedsHumanPostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	// 指向一个已关闭的端口(连接拒绝)。
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	du, _ := url.Parse(dead.URL)
	dead.Close()
	if _, err := s.pool.Exec(ctx, `UPDATE traffic SET host=$1, url=$2 WHERE id=501`, du.Host, dead.URL+"/api/user?id=2"); err != nil {
		t.Fatal(err)
	}
	s.skepticProxyURL = newSkepticTestProxy(t, s, du.Host).URL
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 || out["verdict"] != "needs_human" {
		t.Fatalf("unreachable target must degrade to needs_human, got %d %v", code, out)
	}
	if v, reason, _ := skepticVerdictOf(t, s, ctx, "sk-f1"); v != "needs_human" || reason == "" {
		t.Errorf("needs_human must persist with explicit reason, got %q %q", v, reason)
	}
}

// 越界目标: 证据 host 不在任务 scope → egress 网络层拦截 → needs_human。
// (Skeptic 不绕过 scope —— 与 runner 同一条 fail-closed 边界。)
func TestSkepticOutOfScopeBlockedPostgresOptional(t *testing.T) {
	s, _, target := skepticFixture(t)
	tu, _ := url.Parse(target.URL)
	// 代理 scope 缓存换成别的 host: 本目标越界。
	s.skepticProxyURL = newSkepticTestProxy(t, s, "other.invalid").URL
	_ = tu
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 || out["verdict"] != "needs_human" {
		t.Fatalf("out-of-scope replay must be blocked and degrade to needs_human, got %d %v", code, out)
	}
}

// 写请求重放: deny 规则命中 → 不发请求, needs_human + 审批留痕。
// 任务预授权不能豁免 deny(与 internalPrecheck 同口径)。
func TestSkepticWriteReplayRespectsDenyPostgresOptional(t *testing.T) {
	s, ctx, target := skepticFixture(t)
	tu, _ := url.Parse(target.URL)
	if _, err := s.pool.Exec(ctx, `
		UPDATE traffic SET method='POST', url=$1, req_body='{"amount":999}' WHERE id=501`,
		target.URL+"/api/redeem"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE tasks SET preauth_writes=true WHERE id='sk-task'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO intercept_rules(name,target,type,pattern,action,priority) VALUES
		  ('sk-deny-redeem','tool_input','regex','/api/redeem','deny',1)`); err != nil {
		t.Fatal(err)
	}
	_ = tu
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 || out["verdict"] != "needs_human" {
		t.Fatalf("deny-ruled write replay must be needs_human, got %d %v", code, out)
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM activity WHERE task_id='sk-task' AND payload::text LIKE '%skeptic%'`).Scan(&n)
	if n == 0 {
		t.Error("blocked skeptic replay must leave an audit trail")
	}
}

// 裁决历史: 每次运行落一条 finding_skeptic_runs; API 可查。
func TestSkepticHistoryPostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	for i := 0; i < 2; i++ {
		if code, _ := postSkeptic(t, s, "sk-f1", `{}`); code != 200 {
			t.Fatalf("run %d failed", i)
		}
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM finding_skeptic_runs WHERE finding_id='sk-f1'`).Scan(&n)
	if n != 2 {
		t.Errorf("each run must be recorded, got %d", n)
	}
	req := httptest.NewRequest("GET", "/api/findings/sk-f1/skeptic", nil)
	req.SetPathValue("id", "sk-f1")
	rec := httptest.NewRecorder()
	s.skepticHistory(rec, req)
	if rec.Code != 200 {
		t.Fatalf("history endpoint must work, got %d", rec.Code)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Items) != 2 {
		t.Errorf("history must return both runs, got %d", len(out.Items))
	}
}

// 路由鉴权: 匿名 POST/GET 一律 401。
func TestSkepticRoutesRequireAuthPostgresOptional(t *testing.T) {
	s, _, _ := skepticFixture(t)
	s.jwtKey = bytes.Repeat([]byte("k"), 32)
	h := s.Routes()
	for _, m := range []struct{ method, path string }{
		{"POST", "/api/findings/sk-f1/skeptic"},
		{"GET", "/api/findings/sk-f1/skeptic"},
	} {
		req := httptest.NewRequest(m.method, m.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Errorf("%s %s anonymous must be 401, got %d", m.method, m.path, rec.Code)
		}
	}
}

// 振荡: 历史 tp/fp 交替达上限 → oscillating, 不自动定案。
func TestSkepticOscillationNotAutoResolvedPostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO finding_skeptic_runs(finding_id,verdict,reason,probes) VALUES
		  ('sk-f1','verified_tp','seed',2),('sk-f1','verified_fp','seed',2)`); err != nil {
		t.Fatal(err)
	}
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 {
		t.Fatalf("run failed: %d", code)
	}
	if out["verdict"] != "oscillating" {
		t.Fatalf("tp/fp/tp history must be oscillating, got %v", out)
	}
	if v, _, _ := skepticVerdictOf(t, s, ctx, "sk-f1"); v != "oscillating" {
		t.Errorf("oscillating must persist, got %q", v)
	}
}

// scope 授予机制: internalScopes 只下发 running 任务 + 持有未过期授予的任务。
// 授予不扩 scope(仍是任务自己的), 到期/撤销立即回到 fail-closed。
func TestSkepticScopeGrantLifecyclePostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t) // sk-task status='done'
	scopesOf := func() map[string]bool {
		req := httptest.NewRequest("GET", "/api/internal/scopes", nil)
		rec := httptest.NewRecorder()
		s.internalScopes(rec, req)
		var out struct {
			Tasks []struct {
				TaskID string `json:"task_id"`
			} `json:"tasks"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		m := map[string]bool{}
		for _, x := range out.Tasks {
			m[x.TaskID] = true
		}
		return m
	}
	if scopesOf()["sk-task"] {
		t.Fatal("done task must not be in scopes without a grant (fail-closed)")
	}
	gid, err := s.grantSkepticScope(ctx, "sk-task", "sk-f1")
	if err != nil {
		t.Fatal(err)
	}
	if !scopesOf()["sk-task"] {
		t.Fatal("granted task must appear in scopes for replay")
	}
	s.revokeSkepticScope(ctx, "sk-task", gid)
	if scopesOf()["sk-task"] {
		t.Fatal("revoked grant must remove the task from scopes immediately")
	}
	// 过期授予同样失效(不依赖撤销路径)。
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO skeptic_grants(task_id, finding_id, expires_at) VALUES('sk-task','sk-f1', now() - interval '1 second')`); err != nil {
		t.Fatal(err)
	}
	if scopesOf()["sk-task"] {
		t.Fatal("expired grant must not keep the task reachable")
	}
}

var _ = io.Discard
var _ = time.Second
// ★ 会话硬化: 原证据 2xx, 重放拿 401 → needs_human(缺会话没测成),
// 绝不是 verified_fp。目标从「回阳性」变成「要登录」, 模拟会话过期。
func TestSkepticSessionLossNeedsHumanPostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	// 新目标: 一律 401(会话过期/凭据丢失形态)。
	walled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	}))
	defer walled.Close()
	wu, _ := url.Parse(walled.URL)
	if _, err := s.pool.Exec(ctx, `UPDATE traffic SET host=$1, url=$2 WHERE id=501`, wu.Host, walled.URL+"/api/user?id=2"); err != nil {
		t.Fatal(err)
	}
	s.skepticProxyURL = newSkepticTestProxy(t, s, wu.Host).URL
	code, out := postSkeptic(t, s, "sk-f1", `{}`)
	if code != 200 || out["verdict"] != "needs_human" {
		t.Fatalf("2xx evidence replayed to 401 must be needs_human, got %d %v", code, out)
	}
	reason, _ := out["reason"].(string)
	if !strings.Contains(reason, "session") && !strings.Contains(reason, "auth") {
		t.Errorf("reason must explain the possible session loss, got %q", reason)
	}
	if _, _, status := skepticVerdictOf(t, s, ctx, "sk-f1"); status != "open" {
		t.Errorf("human status must stay open, got %q", status)
	}
}

// ★ 时间差 oracle: 攻击注入 sleep(真实延迟), 对照正常 → verified_tp;
// 修复后不再延迟 → verified_fp。延迟是真实的(测试目标真 sleep), 不 mock。
func TestSkepticTimeBasedOraclePostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	inject := true
	var mu sync.Mutex
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		on := inject
		mu.Unlock()
		if strings.Contains(r.URL.RawQuery, "sleep") && on {
			time.Sleep(400 * time.Millisecond)
		}
		fmt.Fprint(w, `ok`)
	}))
	defer slow.Close()
	su, _ := url.Parse(slow.URL)
	// 证据: 攻击请求带 sleep 参数, 记录的正常延迟 40ms(对照参照)。
	if _, err := s.pool.Exec(ctx, `
		UPDATE traffic SET host=$1, url=$2, duration_ms=450, resp_body='ok' WHERE id=501`,
		su.Host, slow.URL+"/api/ping?host=127.0.0.1;sleep+0.4"); err != nil {
		t.Fatal(err)
	}
	// 绑定 baseline(干净请求, 记录正常延迟 40ms)作为时间参照。
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,resp_body,duration_ms,source) VALUES
		  (502,'sk-task',$1,'GET',$2,200,'ok',40,'egress')`,
		su.Host, slow.URL+"/api/ping?host=127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO finding_traffic_bindings(finding_id,traffic_id,role,position) VALUES('sk-f1',502,'baseline',1)`); err != nil {
		t.Fatal(err)
	}
	s.skepticProxyURL = newSkepticTestProxy(t, s, su.Host).URL
	code, out := postSkeptic(t, s, "sk-f1", `{"time_based":true,"delay_ms":400,"tolerance_ms":250}`)
	if code != 200 || out["verdict"] != "verified_tp" {
		t.Fatalf("real injected delay must verify as tp, got %d %v", code, out)
	}
	// 修复后: 不再 sleep → verified_fp(可重放但信号消失)。
	mu.Lock()
	inject = false
	mu.Unlock()
	code, out = postSkeptic(t, s, "sk-f1", `{"time_based":true,"delay_ms":400,"tolerance_ms":250}`)
	if code != 200 || out["verdict"] != "verified_fp" {
		t.Fatalf("fixed target (no delay) must verify as fp, got %d %v", code, out)
	}
	if _, _, status := skepticVerdictOf(t, s, ctx, "sk-f1"); status != "open" {
		t.Errorf("human status must stay open, got %q", status)
	}
}

// 时间 oracle 缺正常参照(证据 duration_ms=0) → 不伪造 clean → needs_human。
func TestSkepticTimeBasedNoReferencePostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "sleep") {
			time.Sleep(400 * time.Millisecond)
		}
		fmt.Fprint(w, `ok`)
	}))
	defer slow.Close()
	su, _ := url.Parse(slow.URL)
	if _, err := s.pool.Exec(ctx, `
		UPDATE traffic SET host=$1, url=$2, duration_ms=0, resp_body='ok' WHERE id=501`,
		su.Host, slow.URL+"/api/ping?host=127.0.0.1;sleep+0.4"); err != nil {
		t.Fatal(err)
	}
	s.skepticProxyURL = newSkepticTestProxy(t, s, su.Host).URL
	code, out := postSkeptic(t, s, "sk-f1", `{"time_based":true,"delay_ms":400,"tolerance_ms":250}`)
	if code != 200 || out["verdict"] != "needs_human" {
		t.Fatalf("without a normal-latency reference the verdict must be needs_human, got %d %v", code, out)
	}
}
