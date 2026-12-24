package server

// facts_pg_test.go —— P0 事实链 / not-applicable / P1 全局资产图 / trace 共享
// 的真实 DB 契约。命名 PostgresOptional 进 CI PG 段(零 skip 门禁)。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// factsFixture: 两个同 scope 任务 + 一个不同 scope 任务(继承边界对照)。
func factsFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	scopeA, _ := json.Marshal([]string{"http://shop.test:8080"})
	scopeB, _ := json.Marshal([]string{"http://other.test"})
	for _, tk := range []struct {
		id    string
		scope []byte
	}{{"fa-t1", scopeA}, {"fa-t2", scopeA}, {"fa-t3", scopeB}} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES($1,'synthetic','running',$2)`, tk.id, tk.scope); err != nil {
			t.Fatal(err)
		}
	}
	return s, ctx
}

func wbPost(t *testing.T, s *Server, body string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/internal/writeback", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.internalWriteback(rec, req)
	if rec.Code != 200 {
		t.Fatalf("writeback http %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// 事实写回: 无证据拒绝, 有证据入库; invalidate 后依赖不再满足。
func TestFactsWritebackEvidenceGatePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	out := wbPost(t, s, `{"task_id":"fa-t1","intent_id":"i1","facts":[
		{"key":"session.alice","value":"tok-1","evidence":"POST /auth/login -> 302 Set-Cookie: session_token=tok-1"},
		{"key":"bogus.no-evidence","value":"x"}]}`)
	if out["facts"].(float64) != 1 || out["facts_rejected"].(float64) != 1 {
		t.Fatalf("evidence gate: %v", out)
	}
	est := s.establishedFacts(ctx, "fa-t1")
	if !est["session.alice"] || est["bogus.no-evidence"] {
		t.Fatalf("established set: %v", est)
	}
	// invalidate 同样要证据: 无证据的推翻被拒, 事实保持
	out = wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"session.alice","invalidate":true}]}`)
	if out["facts_rejected"].(float64) != 1 || !s.establishedFacts(ctx, "fa-t1")["session.alice"] {
		t.Fatalf("invalidation without evidence must be rejected: %v", out)
	}
	// 带证据推翻 → 依赖失效(fail-closed)
	wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"session.alice","invalidate":true,"evidence":"GET /me -> 401 session expired"}]}`)
	if s.establishedFacts(ctx, "fa-t1")["session.alice"] {
		t.Fatal("evidenced invalidation must remove the fact from the established set")
	}
	if factRequirementsMet([]string{"session.alice"}, s.establishedFacts(ctx, "fa-t1")) {
		t.Fatal("dependent intent must become not-ready after invalidation")
	}
}

// claim: requires 未就绪 → 409; 事实到位 → 200 且回喂 facts; 挂起意图不被烧掉。
func TestClaimRequiresGateAndFactFeedPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO intents(id,task_id,round,seq,objective,target,mode,requires)
		VALUES('fa-i1','fa-t1',1,1,'abuse gold-tier refund','http://shop.test:8080','normal','["tier.gold"]')`); err != nil {
		t.Fatal(err)
	}
	claim := func() (int, map[string]any) {
		req := httptest.NewRequest("POST", "/api/internal/claim", strings.NewReader(`{"intent_id":"fa-i1"}`))
		rec := httptest.NewRecorder()
		s.internalClaim(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, _ := claim(); code != 409 {
		t.Fatalf("unmet precondition must be 409, got %d", code)
	}
	var st string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM intents WHERE id='fa-i1'`).Scan(&st)
	if st != "pending" {
		t.Fatalf("rejected claim must leave intent pending, got %s", st)
	}
	wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"tier.gold","value":"gold","evidence":"GET /me -> 200 tier=gold"}]}`)
	code, out := claim()
	if code != 200 {
		t.Fatalf("established precondition must allow claim, got %d", code)
	}
	facts, _ := out["facts"].([]any)
	if len(facts) != 1 {
		t.Fatalf("claim must feed established facts: %v", out["facts"])
	}
	f0 := facts[0].(map[string]any)
	if f0["key"] != "tier.gold" || f0["evidence"] == "" {
		t.Fatalf("fact feed shape: %v", f0)
	}
}

// not-applicable: 凭空 traffic_id / 未发生的请求一律拒绝;
// 真实请求引证(method+url)可入库; 后续矛盾 2xx 自动重开。
func TestDispositionEvidenceAndReopenPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	// 真实发生过的探测: 该面全部 404(不适用常态)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9001,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/invoices',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	// 捏造 id → 拒绝
	out := wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/invoices","reason":"all 404","traffic_id":999999}]}`)
	if out["dispositions_rejected"].(float64) != 1 {
		t.Fatalf("fabricated traffic id must be rejected: %v", out)
	}
	// 引证真实请求(method+url, 沙箱看不到主键) → 入库
	out = wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/invoices","reason":"route family absent: all probes 404","method":"GET","url":"http://shop.test:8080/api/invoices"}]}`)
	if out["dispositions"].(float64) != 1 {
		t.Fatalf("real-request citation must be accepted: %v", out)
	}
	na := s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["surface:/api/invoices"]; !ok {
		t.Fatalf("disposition must be active: %v", na)
	}
	// 覆盖判定: 该面不再计缺口(unexploredSurfaces 过滤)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO assets(task_id,kind,value,dedup_key) VALUES('fa-t1','surface','/api/invoices','surface:/api/invoices')`); err != nil {
		t.Fatal(err)
	}
	for _, sf := range s.unexploredSurfaces(ctx, "fa-t1") {
		if strings.Contains(sf, "/api/invoices") {
			t.Fatalf("not-applicable surface must not count as hard gap: %v", sf)
		}
	}
	// 矛盾流量: 该面真实 2xx → 声明自动重开, 缺口复活
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9002,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/invoices',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	na = s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["surface:/api/invoices"]; ok {
		t.Fatal("contradicting 2xx must reopen the disposition")
	}
	var dst string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM surface_dispositions WHERE task_id='fa-t1' AND dimension='surface:/api/invoices'`).Scan(&dst)
	if dst != "reopened" {
		t.Fatalf("disposition row must be reopened, got %s", dst)
	}
}

// 真实任务观察: worker 把描述写进 dimension、用复合覆盖维度名。
// 归一必须救回合法声明; 复合声明展开到成员维度且任一矛盾即整体重开。
func TestDispositionNormalizationAndCompoundPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9201,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/pay',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	// 描述性尾巴 → 归一后入库(证据仍是真实流量)
	out := wbPost(t, s, `{"task_id":"fa-t1","dispositions":[
		{"dimension":"surface:/api/pay (payment endpoints absent)","reason":"all 404","method":"GET","url":"http://shop.test:8080/api/pay"},
		{"dimension":"payment-state/numeric-precision","reason":"no payment domain on target","method":"GET","url":"http://shop.test:8080/api/pay"}]}`)
	if out["dispositions"].(float64) != 2 {
		t.Fatalf("normalized + compound dispositions must be accepted: %v", out)
	}
	na := s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["surface:/api/pay"]; !ok {
		t.Fatalf("descriptive tail must be stripped: %v", na)
	}
	// 复合声明展开: 两个成员维度都可查(coverageSplit 按单维查表)
	if _, ok := na["payment-state"]; !ok {
		t.Fatalf("compound must expand to members: %v", na)
	}
	if _, ok := na["numeric-precision"]; !ok {
		t.Fatalf("compound must expand to both members: %v", na)
	}
	// 多路径列表语义不明确 → 仍拒绝(不静默只关第一个)
	out = wbPost(t, s, `{"task_id":"fa-t1","dispositions":[
		{"dimension":"surface:/api/a,/api/b","reason":"x","method":"GET","url":"http://shop.test:8080/api/pay"}]}`)
	if out["dispositions_rejected"].(float64) != 1 {
		t.Fatalf("multi-path list must stay rejected: %v", out)
	}
	// 任一成员维度出现矛盾 2xx → 复合声明整体重开
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source,resp_body)
		VALUES(9202,'fa-t1','shop.test:8080','POST','http://shop.test:8080/api/checkout',200,'egress','{"status":"pay-success","order":"flipped to success"}')`); err != nil {
		t.Fatal(err)
	}
	na = s.activeDispositions(ctx, "fa-t1")
	if _, ok := na["payment-state"]; ok {
		t.Fatal("contradicting payment traffic must reopen the compound disposition")
	}
	var dst string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM surface_dispositions WHERE task_id='fa-t1' AND dimension='payment-state/numeric-precision'`).Scan(&dst)
	if dst != "reopened" {
		t.Fatalf("compound row must be reopened, got %s", dst)
	}
}

// 控制台读 dispositions 前必须先对照真实流量重算: 矛盾流量到达后、下一轮
// planner 之前, API 不得继续展示已作废的 not_applicable(重开是懒触发的,
// 读路径也要触发, 否则窗口期内人看到的是假状态)。
func TestDispositionsAPIReopensStalePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9301,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/refunds',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	out := wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/refunds","reason":"all 404","method":"GET","url":"http://shop.test:8080/api/refunds"}]}`)
	if out["dispositions"].(float64) != 1 {
		t.Fatalf("seed disposition: %v", out)
	}
	// 矛盾 2xx 直接落库(模拟 egress 上报, 不经写回自检)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9302,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/refunds',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/tasks/fa-t1/dispositions", nil)
	req.SetPathValue("id", "fa-t1")
	rec := httptest.NewRecorder()
	s.taskDispositionsAPI(rec, req)
	if rec.Code != 200 {
		t.Fatalf("dispositions api: %d", rec.Code)
	}
	var body struct {
		Dispositions []struct{ Dimension, Status string } `json:"dispositions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Dispositions) != 1 || body.Dispositions[0].Status != "reopened" {
		t.Fatalf("api read must reopen stale disposition, got %+v", body.Dispositions)
	}
}

// 全局资产: 同 scope 新任务继承(带 inherited 标记+锚点); 不同 scope 绝不继承;
// 删除任务清除自身贡献, 不影响他任务已继承副本。
func TestGlobalAssetInheritanceScopeAndPurgePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	wbPost(t, s, `{"task_id":"fa-t1","assets":[
		{"kind":"credential","value":"alice:pw1","meta":"registered"},
		{"kind":"endpoint","value":"http://shop.test:8080/api/orders"},
		{"kind":"note","value":"scratch note"},
		{"kind":"endpoint","value":"http://evil.test/x"}]}`)
	// 晋升: 白名单类别入库, note/越界 URL 不入
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM global_assets WHERE source_task='fa-t1'`).Scan(&n)
	if n != 2 {
		t.Fatalf("promote whitelist/scope gate: got %d rows want 2", n)
	}
	// 同 scope 任务继承
	if got := s.inheritGlobalAssets(ctx, "fa-t2", []string{"http://shop.test:8080"}); got != 2 {
		t.Fatalf("same-scope inherit: %d", got)
	}
	var meta string
	_ = s.pool.QueryRow(ctx, `SELECT meta FROM assets WHERE task_id='fa-t2' AND kind='credential'`).Scan(&meta)
	if !strings.Contains(meta, `"inherited":true`) {
		t.Fatalf("inherited marker missing: %s", meta)
	}
	var anchors int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM task_asset_anchors WHERE task_id='fa-t2'`).Scan(&anchors)
	if anchors != 2 {
		t.Fatalf("anchors: %d", anchors)
	}
	// 幂等: 再继承不重复
	if got := s.inheritGlobalAssets(ctx, "fa-t2", []string{"http://shop.test:8080"}); got != 0 {
		t.Fatalf("idempotent inherit: %d", got)
	}
	// 不同 scope 绝不互借
	if got := s.inheritGlobalAssets(ctx, "fa-t3", []string{"http://other.test"}); got != 0 {
		t.Fatalf("cross-scope inheritance must be zero, got %d", got)
	}
	// 删除贡献任务: 全局条目清除, 他任务已继承副本保留
	req := httptest.NewRequest("DELETE", "/api/tasks/fa-t1", nil)
	req.SetPathValue("id", "fa-t1")
	rec := httptest.NewRecorder()
	s.deleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("deleteTask: %d %s", rec.Code, rec.Body.String())
	}
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM global_assets WHERE source_task='fa-t1'`).Scan(&n)
	if n != 0 {
		t.Fatalf("purge contributions: %d left", n)
	}
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM assets WHERE task_id='fa-t2'`).Scan(&n)
	if n != 2 {
		t.Fatalf("inherited copies in other task must survive: %d", n)
	}
}

// trace 共享: 检索命中同伴 observation; task 由 intent 推导 —— 伪造 task_id
// 不能跨任务读; exclude 自己的意图; 非法参数 400。
func TestTraceSearchIsolationPostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	for _, it := range []struct{ id, task string }{{"fa-w1", "fa-t1"}, {"fa-w2", "fa-t1"}, {"fa-w3", "fa-t3"}} {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO intents(id,task_id,round,seq,objective,target) VALUES($1,$2,1,1,'probe orders','http://x')`, it.id, it.task); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []struct {
		intent, task, payload string
	}{{"fa-w1", "fa-t1", `{"output":"error: unknown field hidden_flag=1"}`},
		{"fa-w2", "fa-t1", `{"output":"my own observation hidden_flag"}`},
		{"fa-w3", "fa-t3", `{"output":"other task secret hidden_flag"}`}} {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO activity(tenant_id,task_id,intent_id,kind,payload) VALUES('t-default',$1,$2,'observation',$3)`,
			a.task, a.intent, a.payload); err != nil {
			t.Fatal(err)
		}
	}
	search := func(body string) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/api/internal/traces", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.internalTraces(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// fa-w2 检索: 只见同任务同伴(fa-w1), 不见自己、不见他任务
	code, out := search(`{"intent_id":"fa-w2","task_id":"fa-t3","q":"hidden_flag"}`)
	if code != 200 {
		t.Fatalf("search http %d", code)
	}
	items := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("must see exactly the peer observation, got %d (%v)", len(items), items)
	}
	it0 := items[0].(map[string]any)
	if it0["intent_id"] != "fa-w1" || out["task_id"] != "fa-t1" {
		t.Fatalf("task must be derived from intent, not client: %v", out)
	}
	// 不存在的意图 → 404(不回退全平台)
	if code, _ := search(`{"intent_id":"nope","q":"x"}`); code != 404 {
		t.Fatalf("unknown intent must 404, got %d", code)
	}
	// 非法 kind → 400
	if code, _ := search(`{"intent_id":"fa-w2","kind":"bad kind!"}`); code != 400 {
		t.Fatalf("invalid kind must 400, got %d", code)
	}
	// 执行面只取 worker 过程 kind: 检索自身的 system 审计行(payload 含 q)
	// 不得自我命中 —— 否则 matched 会把"查过什么"算成"同伴观察到什么"。
	code, out = search(`{"intent_id":"fa-w2","q":"peer trace search"}`)
	if code != 200 || out["matched"].(float64) != 0 {
		t.Fatalf("worker search must not hit its own audit rows: %v %v", code, out)
	}
	// 控制台检索面: 全量命中(含自己的观察与 system 留痕), matched 口径如实
	req := httptest.NewRequest("GET", "/api/tasks/fa-t1/traces?q=hidden_flag&kind=observation", nil)
	req.SetPathValue("id", "fa-t1")
	rec := httptest.NewRecorder()
	s.taskTraces(rec, req)
	if rec.Code != 200 {
		t.Fatalf("console traces: %d", rec.Code)
	}
	var cout map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &cout)
	if cout["matched"].(float64) != 2 {
		t.Fatalf("console matched: %v", cout)
	}
}

// executePlannerRound 的 requires 持久化与挂起: 未就绪意图落 pending 不烧沙箱,
// 事实到位后 dispatchWaitingIntents 放行(离线回归已锁 runPlannerRounds 分支)。
func TestPlannerRequiresPersistencePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	// 沙箱注入: 记录真实派单的意图集合(不起容器)。契约验证的是编排语义:
	// 就绪即派、未就绪挂起、事实到位后放行 —— 与 docker 是否可用无关。
	// 注入后端同时模拟 runner 领取(与真实 claim 相同的状态迁移),
	// 否则派过的意图停留 pending, 下一轮会被当作未跑意图重复派单。
	var dispatched [][]string
	s.sandboxRunner = func(c context.Context, _ string, ids []string, _ int) error {
		dispatched = append(dispatched, append([]string(nil), ids...))
		for _, id := range ids {
			_, _ = s.pool.Exec(c, `UPDATE intents SET status='running', claimed_by='runner', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed')`, id)
		}
		return nil
	}
	d := &plannerDecision{intents: []plannerIntent{
		{Objective: "login as alice", Target: "http://shop.test:8080", Requires: nil},
		{Objective: "abuse refund with gold tier", Target: "http://shop.test:8080", Requires: []string{"Tier.Gold", "tier.gold", "!!!"}},
	}}
	_ = s.executePlannerRound(ctx, "fa-t1", 1, budget{Workers: 2, MaxTurns: 12}, d)
	if len(dispatched) != 1 || len(dispatched[0]) != 1 {
		t.Fatalf("only the ready intent must run this round: %v", dispatched)
	}
	var reqB []byte
	var st string
	if err := s.pool.QueryRow(ctx, `
		SELECT requires, status FROM intents WHERE task_id='fa-t1' AND objective='abuse refund with gold tier'`).Scan(&reqB, &st); err != nil {
		t.Fatal(err)
	}
	var req []string
	_ = json.Unmarshal(reqB, &req)
	if fmt.Sprint(req) != "[tier.gold]" || st != "pending" {
		t.Fatalf("sanitized requires + pending: %v %s", req, st)
	}
	// dispatch 未就绪 → false(不烧沙箱)
	nBefore := len(dispatched)
	if s.dispatchWaitingIntents(ctx, "fa-t1", 2, budget{Workers: 2, MaxTurns: 12}) {
		t.Fatal("must not dispatch while preconditions unmet")
	}
	if len(dispatched) != nBefore {
		t.Fatal("no sandbox may run while preconditions unmet")
	}
	// 事实到位 → dispatch 返回 true 且真实派单(注入后端记录到该意图 id)
	wbPost(t, s, `{"task_id":"fa-t1","facts":[{"key":"tier.gold","value":"gold","evidence":"GET /me -> 200 tier=gold"}]}`)
	if !s.dispatchWaitingIntents(ctx, "fa-t1", 2, budget{Workers: 2, MaxTurns: 12}) {
		t.Fatal("must dispatch once preconditions established")
	}
	if len(dispatched) != nBefore+1 || len(dispatched[nBefore]) != 1 {
		t.Fatalf("waiting intent must actually run: %v", dispatched)
	}
	// 放行的必须正是那条挂起意图(而不是重新派了别的)
	var wid string
	_ = s.pool.QueryRow(ctx, `SELECT id FROM intents WHERE task_id='fa-t1' AND objective='abuse refund with gold tier'`).Scan(&wid)
	if dispatched[nBefore][0] != wid {
		t.Fatalf("dispatch must target the waiting intent: got %v want %s", dispatched[nBefore], wid)
	}
	// situation 渲染: 事实段出现且不重复确立
	sit := s.factsSituation(ctx, "fa-t1")
	if !strings.Contains(sit, "tier.gold") || !strings.Contains(sit, "ESTABLISHED FACTS") {
		t.Fatalf("facts situation: %s", sit)
	}
}

// 矩阵 not-applicable 落格与重开擦除(refreshTestPlan 路径, 真实 DB)。
func TestPlanDispositionLifecyclePostgresOptional(t *testing.T) {
	s, ctx := factsFixture(t)
	m := &appModel{Modules: []modelModule{{Name: "invoices", Endpoints: []string{"GET /api/invoices"}}}}
	s.saveAppModel(ctx, "fa-t1", m, true)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9101,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/invoices',404,'egress')`); err != nil {
		t.Fatal(err)
	}
	wbPost(t, s, `{"task_id":"fa-t1","dispositions":[{"dimension":"surface:/api/invoices","reason":"absent","method":"GET","url":"http://shop.test:8080/api/invoices"}]}`)
	s.refreshTestPlan(ctx, "fa-t1")
	p := s.loadTestPlan(ctx, "fa-t1")
	if p == nil || len(p.Cells) == 0 {
		t.Fatal("plan must compile")
	}
	naCount := 0
	for _, c := range p.Cells {
		if strings.HasPrefix(c.Reason, "not-applicable:") {
			naCount++
		}
	}
	if naCount != len(cellDims) {
		t.Fatalf("whole module row must be marked, got %d", naCount)
	}
	if containsStr(planCellGaps(p), "invoices/authz") {
		t.Fatal("not-applicable cells must not block convergence")
	}
	// 矛盾 2xx → 重开 → refresh 后标注擦除, 缺口复活
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source)
		VALUES(9102,'fa-t1','shop.test:8080','GET','http://shop.test:8080/api/invoices',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	s.refreshTestPlan(ctx, "fa-t1")
	p = s.loadTestPlan(ctx, "fa-t1")
	for _, c := range p.Cells {
		if strings.HasPrefix(c.Reason, "not-applicable:") {
			t.Fatalf("stale not-applicable after reopen: %+v", c)
		}
	}
	if !containsStr(planCellGaps(p), "invoices/authz") {
		t.Fatal("reopened module must count as gap again")
	}
	_ = http.StatusOK // keep net/http import meaningful across edits
}
