package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// ★ 攻击链图: 每条边都必须来自真实外键, 不造假血缘。
//
// 契约:
//   - task→intent(spawns) / intent→finding(yields) / intent→traffic_group(executes)
//     / finding→traffic(proves, 带角色) 四类边全部可追溯到库里的行;
//   - assets 无 intent_id → 图中不得出现资产归属边;
//   - 发现的 intent_id 悬空/为空 → yields 挂任务根, 不编造意图归属;
//   - 流量按意图聚合(total/denied 真实计数), 不逐条上图;
//   - 被绑定为证据的流量单独成节点, proves 边带 baseline/proof/... 角色;
//   - 不存在的任务 404。

func graphFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO tasks(id,title,status) VALUES('g-task','graph synthetic','done')`); err != nil {
		t.Fatal(err)
	}
	// 2 个意图: i1 有流量有发现; i2 无流量。
	if _, err := db.Exec(ctx, `
		INSERT INTO intents(id,task_id,round,seq,objective,target,status) VALUES
		('g-i1','g-task',1,1,'probe orders','t.test','done'),
		('g-i2','g-task',2,1,'deep chain','t.test','failed')`); err != nil {
		t.Fatal(err)
	}
	// 3 条流量属 i1(1 条拦截), 1 条属 i2 之外(无意图归属, 不得进聚合)。
	if _, err := db.Exec(ctx, `
		INSERT INTO traffic(id,task_id,intent_id,host,method,url,status_code,denied,source) VALUES
		(901,'g-task','g-i1','t.test','GET','http://t.test/api/orders/1',200,false,'egress'),
		(902,'g-task','g-i1','t.test','GET','http://t.test/api/orders/2',200,false,'egress'),
		(903,'g-task','g-i1','evil.test','GET','http://evil.test/x',0,true,'egress'),
		(904,'g-task','','t.test','GET','http://t.test/orphan',200,false,'egress')`); err != nil {
		t.Fatal(err)
	}
	// 3 个发现: f1 属 i1 且有证据绑定; f2 属已不存在的意图(悬空); f3 无意图。
	if _, err := db.Exec(ctx, `
		INSERT INTO findings(id,task_id,intent_id,title,severity,status,verified) VALUES
		('g-f1','g-task','g-i1','IDOR on orders','high','open',true),
		('g-f2','g-task','g-gone','orphan-intent finding','low','open',false),
		('g-f3','g-task','','modeling note','info','open',false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO finding_traffic_bindings(finding_id,traffic_id,role,note,position) VALUES
		('g-f1',901,'baseline','own session',1),
		('g-f1',902,'proof','cross-account',2)`); err != nil {
		t.Fatal(err)
	}
	// 资产: 无 intent_id 列, 图不得画资产归属边。
	if _, err := db.Exec(ctx, `
		INSERT INTO assets(task_id,kind,value,dedup_key) VALUES('g-task','endpoint','/api/orders','g-a1')`); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

func queryGraph(t *testing.T, s *Server, taskID string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/tasks/"+taskID+"/graph", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskGraph(rec, req)
	var out map[string]any
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, out
}

func graphNodes(out map[string]any) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, n := range out["nodes"].([]any) {
		nm := n.(map[string]any)
		m[nm["id"].(string)] = nm
	}
	return m
}

func graphEdges(out map[string]any) []map[string]any {
	var es []map[string]any
	for _, e := range out["edges"].([]any) {
		es = append(es, e.(map[string]any))
	}
	return es
}

func hasEdge(es []map[string]any, from, to, rel string) bool {
	for _, e := range es {
		if e["from"] == from && e["to"] == to && e["rel"] == rel {
			return true
		}
	}
	return false
}

// 主链路: 任务→意图→发现→证据, 每跳都有真实行支撑。
func TestGraphDerivesRealAttackChain(t *testing.T) {
	s, _ := graphFixture(t)
	code, out := queryGraph(t, s, "g-task")
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	ns, es := graphNodes(out), graphEdges(out)
	for _, id := range []string{"task:g-task", "intent:g-i1", "intent:g-i2", "finding:g-f1", "traffic:901", "traffic:902"} {
		if _, ok := ns[id]; !ok {
			t.Fatalf("node %s missing", id)
		}
	}
	if !hasEdge(es, "task:g-task", "intent:g-i1", "spawns") {
		t.Fatal("spawns edge missing")
	}
	if !hasEdge(es, "intent:g-i1", "finding:g-f1", "yields") {
		t.Fatal("yields edge missing")
	}
	// proves 边带角色
	var roles []string
	for _, e := range es {
		if e["from"] == "finding:g-f1" && e["rel"] == "proves" {
			roles = append(roles, e["role"].(string))
		}
	}
	if len(roles) != 2 {
		t.Fatalf("expected 2 proves edges, got %v", roles)
	}
	roleSet := map[string]bool{}
	for _, r := range roles {
		roleSet[r] = true
	}
	if !roleSet["baseline"] || !roleSet["proof"] {
		t.Fatalf("proves edges must carry roles, got %v", roles)
	}
	// 意图状态/轮次真实回传
	if ns["intent:g-i2"]["state"] != "failed" || ns["intent:g-i2"]["round"].(float64) != 2 {
		t.Fatalf("intent state/round must be factual: %#v", ns["intent:g-i2"])
	}
	// 发现 severity/verified 真实回传
	if ns["finding:g-f1"]["severity"] != "high" || ns["finding:g-f1"]["verified"] != true {
		t.Fatalf("finding severity/verified must be factual: %#v", ns["finding:g-f1"])
	}
}

// 流量聚合: total/denied 是真实计数; 无意图归属的流量不进任何聚合。
func TestGraphAggregatesTrafficHonestly(t *testing.T) {
	s, _ := graphFixture(t)
	_, out := queryGraph(t, s, "g-task")
	ns, es := graphNodes(out), graphEdges(out)
	tg, ok := ns["traffic_group:g-i1"]
	if !ok {
		t.Fatal("traffic group for i1 missing")
	}
	if tg["total"].(float64) != 3 || tg["denied"].(float64) != 1 {
		t.Fatalf("aggregate must count real rows (3 total / 1 denied), got %#v", tg)
	}
	if !hasEdge(es, "intent:g-i1", "traffic_group:g-i1", "executes") {
		t.Fatal("executes edge missing")
	}
	// i2 无流量 → 不得捏造聚合节点
	if _, ok := ns["traffic_group:g-i2"]; ok {
		t.Fatal("must not fabricate a traffic group for an intent with no traffic")
	}
	// 无意图归属的流量(904)不得出现在任何聚合/独立节点(它没被绑定为证据)
	if _, ok := ns["traffic:904"]; ok {
		t.Fatal("unattributed, unbound traffic must not appear as an evidence node")
	}
	// 逐条流量不上图: 903 未被绑定 → 只在聚合计数里, 不单独成节点
	if _, ok := ns["traffic:903"]; ok {
		t.Fatal("unbound traffic must stay aggregated, not flood the graph")
	}
}

// 不造假血缘: 悬空/空 intent_id 的发现挂任务根; 资产不画归属边。
func TestGraphNeverFabricatesLineage(t *testing.T) {
	s, _ := graphFixture(t)
	_, out := queryGraph(t, s, "g-task")
	ns, es := graphNodes(out), graphEdges(out)
	// 悬空意图 g-gone 不得成为节点
	if _, ok := ns["intent:g-gone"]; ok {
		t.Fatal("a dangling intent id must not materialize as a node")
	}
	if !hasEdge(es, "task:g-task", "finding:g-f2", "yields") {
		t.Fatal("orphan-intent finding must attach to the task root, not a fabricated intent")
	}
	if !hasEdge(es, "task:g-task", "finding:g-f3", "yields") {
		t.Fatal("intent-less finding must attach to the task root")
	}
	for _, e := range es {
		if e["rel"] == "yields" && e["from"] == "intent:g-gone" {
			t.Fatal("must not attribute a finding to a nonexistent intent")
		}
	}
	// 资产无 intent_id → 图中不得出现资产节点/边
	for id := range ns {
		if len(id) >= 6 && id[:6] == "asset:" {
			t.Fatal("assets have no intent lineage in this schema; do not fabricate asset edges")
		}
	}
	// 每条边的两端都必须是真实节点
	for _, e := range es {
		if _, ok := ns[e["from"].(string)]; !ok {
			t.Fatalf("edge from unknown node %v", e["from"])
		}
		if _, ok := ns[e["to"].(string)]; !ok {
			t.Fatalf("edge to unknown node %v", e["to"])
		}
	}
}

// 不存在的任务 404, 空任务只有根节点。
func TestGraphMissingTaskAndEmptyTask(t *testing.T) {
	s, ctx := graphFixture(t)
	code, _ := queryGraph(t, s, "g-nope")
	if code != 404 {
		t.Fatalf("missing task must 404, got %d", code)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('g-empty','empty','created')`); err != nil {
		t.Fatal(err)
	}
	code, out := queryGraph(t, s, "g-empty")
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	ns, es := graphNodes(out), graphEdges(out)
	if len(ns) != 1 || len(es) != 0 {
		t.Fatalf("empty task must be a single root node, got %d nodes %d edges", len(ns), len(es))
	}
}
