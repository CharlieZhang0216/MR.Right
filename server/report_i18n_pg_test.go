package server

// report_i18n_pg_test.go —— 报告数据层翻译管线集成测试(2026-11-30)。
// Opt-in: MRR_AUTH_TEST_PG_DSN 指向一次性独立 PG(与 auth_pg_test 同夹具)。
// 覆盖: 中文任务数据 → EN 导出零 CJK / 缓存命中零重复烧 token /
// LLM 失败诚实降级 / 脱敏先于翻译(明文秘密不进缓存)。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTranslateLLM: 假翻译服务 —— 把输入 JSON 数组逐条映射为
// "EN[<原文>]" 前缀剥离后的确定性英文(测试不依赖真实模型)。
// 这里用简单替换模拟: 汉字段 → 固定英文词, 技术字面量原样。
func fakeTranslateLLM(t *testing.T, calls *atomic.Int64, mode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var input []string
		for _, m := range body.Messages {
			if m.Role == "user" {
				_ = json.Unmarshal([]byte(m.Content), &input)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "fail":
			w.WriteHeader(500)
			fmt.Fprint(w, `{"error":"boom"}`)
			return
		case "truncate":
			// 模拟 P2-14: JSON 开头后被输出额度拦腰截断。
			fmt.Fprint(w, `{"choices":[{"message":{"content":"[\"Race condition double-credits"}}],"usage":{"prompt_tokens":10,"completion_tokens":10},"model":"fake"}`)
			return
		case "lazy":
			// 模拟偷懒: 原样返回中文(译文仍含汉字 → 必须判失败)。
			out, _ := json.Marshal(input)
			fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":10,"completion_tokens":10},"model":"fake"}`, string(out))
			return
		case "jsonvalues":
			// ★ 线上实证形态(2026-11-30): 主模型把 JSON **字符串值**里的中文
			// 与人名当成"取证字面量"逐字保留, 叙述部分却译了 —— 整条仍含汉字,
			// 判不合格。备模型同批干净译出。这里用通用规则复现该形态:
			// 双引号内的汉字保留, 引号外的汉字译掉(不针对任何具体靶机词表)。
			out := make([]string, len(input))
			for i, src := range input {
				out[i] = fakeTranslateKeepQuotedHan(src)
			}
			b, _ := json.Marshal(out)
			fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":10,"completion_tokens":10},"model":"fake"}`, string(b))
			return
		}
		out := make([]string, len(input))
		for i, s := range input {
			out[i] = fakeTranslateOne(s)
		}
		b, _ := json.Marshal(out)
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":10,"completion_tokens":10},"model":"fake"}`, string(b))
	}))
}

// fakeTranslateOne: 确定性"翻译"(测试替身, 非产品词表): 汉字串整体替换为
// 英文占位, 保留 ASCII 技术字面量。产品实现走真实 LLM, 不依赖此映射。
func fakeTranslateOne(s string) string {
	var b strings.Builder
	inHan := false
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			if !inHan {
				b.WriteString("zh-text")
				inHan = true
			}
			continue
		}
		inHan = false
		b.WriteRune(r)
	}
	return b.String()
}

// fakeTranslateKeepQuotedHan: 复现"JSON 值内中文被当字面量保留"的模型行为
// (测试替身, 通用规则: 引号内汉字保留, 引号外汉字译掉)。产品实现不依赖它。
func fakeTranslateKeepQuotedHan(s string) string {
	var b strings.Builder
	inQuote, inHan := false, false
	for _, r := range s {
		if r == '"' {
			inQuote = !inQuote
			inHan = false
			b.WriteRune(r)
			continue
		}
		if r >= 0x4E00 && r <= 0x9FFF {
			if inQuote {
				b.WriteRune(r)
				continue
			}
			if !inHan {
				b.WriteString("zh-text")
				inHan = true
			}
			continue
		}
		inHan = false
		b.WriteRune(r)
	}
	return b.String()
}

func seedChineseReportTask(t *testing.T, s *Server, ctx context.Context) string {
	t.Helper()
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO tasks(title, goal, scope, status, result, authz_note)
		VALUES($1,$2,$3,'done',$4,$5) RETURNING id`,
		"demo-wealth 灰盒渗透（客户+管理员双账号）",
		"对目标做全面灰盒渗透测试，重点资金业务逻辑。",
		`["192.0.2.10:3000"]`,
		"发现 2 个确认漏洞，整体风险严重。",
		"内部靶场，工单 QA-1").Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO findings(task_id, title, severity, detail, evidence, status, verified)
		VALUES($1,$2,'critical',$3,$4,'open',true)`,
		id, "资金赎回竞态条件导致双重入账",
		"两个并发赎回请求双双返回 200，余额翻倍。",
		"POST /api/holdings/1/redeem -> 200 {\"ok\":true}\n响应：{\"msg\":\"赎回成功\"}")
	// ★ 第二条发现: JSON 字符串值内中文 + 人名(线上顽固未译的通用形态)。
	_, err = s.pool.Exec(ctx, `
		INSERT INTO findings(task_id, title, severity, detail, evidence, status, verified)
		VALUES($1,$2,'high',$3,$4,'open',true)`,
		id, "越权上下文切换",
		"product 角色账号（演示用户，13800000002）经 admin-login 登录获得会话后，使用 X-Admin-Context 切换到其他租户。",
		"POST /api/auth/send-code -> 200 {\"code\":\"403244\",\"message\":\"模拟验证码已生成\"}")
	if err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO assets(task_id, kind, value, meta, dedup_key) VALUES
		($1,'note','演示账号说明','所有账号密码 demo1234','qa-note-1'),
		($1,'credential','13800000001 / demo1234','','qa-cred-1')`, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO approvals(task_id, command, rule_name, status, decided_by)
		VALUES($1,'curl -X POST http://x/api','自定义写操作规则','approved','qa-user')`, id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func exportEN(t *testing.T, s *Server, id, format string, redact bool) *httptest.ResponseRecorder {
	t.Helper()
	url := "/api/tasks/" + id + "/report?lang=en&format=" + format
	if redact {
		url += "&redact=1"
	}
	req := httptest.NewRequest("GET", url, nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.exportReport(rec, req)
	if rec.Code != 200 {
		t.Fatalf("export %s: %d %s", format, rec.Code, rec.Body.String())
	}
	return rec
}

// TestReportEnglishTranslationPostgresOptional: 端到端 —— 中文任务数据经
// EN 导出后 HTML/MD/JSON 零 CJK(证据原文尾注除外), 二次导出走缓存零 LLM 调用。
func TestReportEnglishTranslationPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "ok")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)

	rec := exportEN(t, s, id, "html", false)
	h := rec.Body.String()
	// 证据原文尾注是取证事实, 允许保留汉字; 其余位置零 CJK。
	hNoOrig := stripOriginalEvidenceNotes(h)
	if loc := cjkReportRe.FindStringIndex(hNoOrig); loc != nil {
		start := max(0, loc[0]-60)
		t.Errorf("EN html still has CJK %q near ...%s...", hNoOrig[loc[0]:loc[1]], hNoOrig[start:min(len(hNoOrig), loc[1]+40)])
	}
	if !strings.Contains(h, "zh-text") {
		t.Error("translated text must appear in EN html")
	}
	if strings.Contains(h, "not translated") {
		t.Error("fully translated report must not carry the untranslated banner")
	}
	md := exportEN(t, s, id, "md", false).Body.String()
	if loc := cjkReportRe.FindStringIndex(stripOriginalEvidenceNotes(md)); loc != nil {
		t.Errorf("EN md still has CJK near ...%s...", md[max(0, loc[0]-40):loc[1]+40])
	}
	// JSON 契约: untranslated=0(全译)。
	var rd map[string]any
	if err := json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd); err != nil {
		t.Fatal(err)
	}
	if n, _ := rd["untranslated"].(float64); n != 0 {
		t.Errorf("untranslated=%v, want 0", rd["untranslated"])
	}
	first := calls.Load()
	if first == 0 {
		t.Fatal("translation must call the LLM pool at least once")
	}
	// 二次导出: 全部缓存命中, 零新增 LLM 调用。
	exportEN(t, s, id, "html", false)
	if calls.Load() != first {
		t.Errorf("second export must hit cache: calls %d -> %d", first, calls.Load())
	}
	// 缓存落库且译文无汉字。
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations`).Scan(&n); err != nil || n == 0 {
		t.Fatalf("cache rows=%d err=%v", n, err)
	}
}

// stripOriginalEvidenceNotes: 去掉证据原文尾注段(翻译后附的取证原文)。
// HTML 里原文在 <pre> 内 [Original ...] 标记之后; MD 在 ``` 块内。
func stripOriginalEvidenceNotes(s string) string {
	marker := "[Original target response / evidence text, verbatim for replay]"
	for {
		i := strings.Index(s, marker)
		if i < 0 {
			return s
		}
		// 原文段直到 </pre>(html) 或 ```(md) 或双换行后的下一节。
		end := len(s)
		for _, stop := range []string{"</pre>", "```"} {
			if j := strings.Index(s[i:], stop); j >= 0 && i+j < end {
				end = i + j
			}
		}
		s = s[:i] + s[end:]
	}
}

// TestReportTranslationFailureDegradesPostgresOptional: LLM 全灭时 EN 导出
// 不得 500、不得丢数据 —— 保留原文 + 显式未译标注 + JSON untranslated>0。
func TestReportTranslationFailureDegradesPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "fail")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)

	rec := exportEN(t, s, id, "html", false)
	h := rec.Body.String()
	if !strings.Contains(h, "资金赎回竞态条件导致双重入账") {
		t.Error("original text must be preserved on translation failure")
	}
	if !strings.Contains(h, "not translated") {
		t.Error("failure must surface the untranslated banner")
	}
	var rd map[string]any
	_ = json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd)
	if n, _ := rd["untranslated"].(float64); n == 0 {
		t.Error("untranslated count must be >0 on failure")
	}
	// 失败不落缓存(下次导出可重试)。
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations`).Scan(&n)
	if n != 0 {
		t.Errorf("failed translations must not be cached, rows=%d", n)
	}
}

// TestReportTranslationLazyOutputRejectedPostgresOptional: 模型原样回中文
// (译文仍含汉字)必须判失败 —— 不入缓存、计入未译, 不得自欺"已翻译"。
func TestReportTranslationLazyOutputRejectedPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "lazy")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)
	var rd map[string]any
	_ = json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd)
	if n, _ := rd["untranslated"].(float64); n == 0 {
		t.Error("Chinese passthrough must count as untranslated")
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations`).Scan(&n)
	if n != 0 {
		t.Errorf("Chinese passthrough must not be cached, rows=%d", n)
	}
}

// TestReportTranslationAfterRedactPostgresOptional: 脱敏先于翻译 ——
// redact=1 的 EN 导出里明文秘密不得出现, 且翻译缓存落的是脱敏后文本。
func TestReportTranslationAfterRedactPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "ok")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)
	h := exportEN(t, s, id, "html", true).Body.String()
	if strings.Contains(h, "demo1234") {
		t.Error("redacted EN report must not leak the secret")
	}
	var leaked int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations WHERE source LIKE '%demo1234%' OR translated LIKE '%demo1234%'`).Scan(&leaked)
	if leaked != 0 {
		t.Errorf("translation cache must store redacted text only, leaked rows=%d", leaked)
	}
}

// TestReportTranslationTruncatedBatchSplitsPostgresOptional: 截断输出
// (P2-14 形态)触发对半拆分重试; 单条仍截断 → 该条降级, 其余条目不受牵连。
func TestReportTranslationTruncatedBatchSplitsPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "truncate")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)
	rec := exportEN(t, s, id, "html", false)
	if rec.Code != 200 {
		t.Fatalf("truncation must degrade, not fail: %d", rec.Code)
	}
	// 多条输入 + 恒截断 → 必然发生拆分(调用数 > 批次数)。
	if calls.Load() < 2 {
		t.Errorf("truncated batch must split and retry, calls=%d", calls.Load())
	}
	if !strings.Contains(rec.Body.String(), "not translated") {
		t.Error("unrecoverable truncation must surface the untranslated banner")
	}
}

// TestReportTranslationResidualFailsOverPostgresOptional: ★ 内容级 failover。
// 主模型把 JSON 字符串值里的中文当取证字面量保留(线上实证形态), 整条译文仍含
// 汉字 → 必须换链序下一家重试, 而不是直接判未译。备模型干净译出后:
// 零未译、干净译文入缓存、主模型的不合格输出不得入缓存。
func TestReportTranslationResidualFailsOverPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var primaryCalls, backupCalls atomic.Int64
	primary := fakeTranslateLLM(t, &primaryCalls, "jsonvalues")
	defer primary.Close()
	backup := fakeTranslateLLM(t, &backupCalls, "ok")
	defer backup.Close()
	// 链序: 主(priority 10) 先试, 备(priority 20) 兜底。
	addProfile(t, s, fmt.Sprintf(`{"name":"primary","base_url":%q,"api_key":"k","model":"m-pro","priority":10}`, primary.URL))
	addProfile(t, s, fmt.Sprintf(`{"name":"backup","base_url":%q,"api_key":"k","model":"m-flash","priority":20}`, backup.URL))
	id := seedChineseReportTask(t, s, ctx)

	var rd map[string]any
	if err := json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd); err != nil {
		t.Fatal(err)
	}
	if n, _ := rd["untranslated"].(float64); n != 0 {
		t.Errorf("residual Chinese must fail over to the next profile, untranslated=%v", rd["untranslated"])
	}
	if backupCalls.Load() == 0 {
		t.Error("backup profile must be tried when the primary leaves Chinese in JSON values")
	}
	h := exportEN(t, s, id, "html", false).Body.String()
	if strings.Contains(h, "not translated") {
		t.Error("fully recovered report must not carry the untranslated banner")
	}
	if loc := cjkReportRe.FindStringIndex(stripOriginalEvidenceNotes(h)); loc != nil {
		t.Errorf("EN html still has CJK near ...%s...", h[max(0, loc[0]-50):loc[1]+30])
	}
	// 缓存里只能是干净译文(主模型的不合格输出不得落库)。
	var dirty int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM report_translations WHERE translated ~ '[\u4e00-\u9fff]'`).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty != 0 {
		t.Errorf("rejected translations must not be cached, dirty rows=%d", dirty)
	}
	var total int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations`).Scan(&total)
	if total == 0 {
		t.Error("clean translations must be cached")
	}
	// ★ 内容不合格不得熔断主模型 —— 它传输层健康, 渗透主链路还要用它。
	prov, err := s.llmProvider(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, ph := range prov.OrderedHealth() {
		if ph.Open {
			t.Errorf("content rejection must not open the breaker: %s open (reason=%s)", ph.Name, ph.Reason)
		}
	}
}

// TestReportTranslationResidualAllProfilesDegradePostgresOptional: 全部模型
// 都留汉字 → 诚实降级(保留原文 + 未译标注), 不得把不合格译文当成功入缓存。
func TestReportTranslationResidualAllProfilesDegradePostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var aCalls, bCalls atomic.Int64
	a := fakeTranslateLLM(t, &aCalls, "jsonvalues")
	defer a.Close()
	b := fakeTranslateLLM(t, &bCalls, "lazy")
	defer b.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"primary","base_url":%q,"api_key":"k","model":"m-pro","priority":10}`, a.URL))
	addProfile(t, s, fmt.Sprintf(`{"name":"backup","base_url":%q,"api_key":"k","model":"m-flash","priority":20}`, b.URL))
	id := seedChineseReportTask(t, s, ctx)
	h := exportEN(t, s, id, "html", false).Body.String()
	if !strings.Contains(h, "not translated") {
		t.Error("unrecoverable residual must surface the untranslated banner")
	}
	if !strings.Contains(h, "模拟验证码已生成") {
		t.Error("original text must be preserved verbatim when no profile can translate it")
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM report_translations WHERE translated ~ '[\u4e00-\u9fff]'`).Scan(&n)
	if n != 0 {
		t.Errorf("no Chinese-bearing translation may be cached, rows=%d", n)
	}
}

// TestReportTranslationCacheHitSkipsLLMPostgresOptional: 缓存命中路径零 LLM
// 调用 —— 内容判据只作用于新翻译, 不得让已缓存文本重新烧 token。
func TestReportTranslationCacheHitSkipsLLMPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "ok")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)
	exportEN(t, s, id, "json", false)
	first := calls.Load()
	if first == 0 {
		t.Fatal("first export must translate")
	}
	var rd map[string]any
	_ = json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd)
	if n, _ := rd["untranslated"].(float64); n != 0 {
		t.Errorf("cached export must stay fully translated, untranslated=%v", rd["untranslated"])
	}
	if calls.Load() != first {
		t.Errorf("cache hit must not call the LLM: %d -> %d", first, calls.Load())
	}
}

// TestReportEnglishJSONBuiltinRuleLabelsPostgresOptional: JSON 是外部契约,
// 必须与 HTML/MD 同口径 —— 内置审批规则名(DB 存中文)在 EN JSON 里也要走
// 静态 RuleMap 映射, 不得只在渲染层翻译而让 JSON 消费者拿到中文。
// 静态映射零 token, 且优先于 LLM(确定性译文不该被模型改写)。
func TestReportEnglishJSONBuiltinRuleLabelsPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var calls atomic.Int64
	srv := fakeTranslateLLM(t, &calls, "ok")
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"tr","base_url":%q,"api_key":"k","model":"fake"}`, srv.URL))
	id := seedChineseReportTask(t, s, ctx)
	// 追加一条内置规则审批(DB 原文中文, 已有静态英文映射)。
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO approvals(task_id, command, rule_name, status, decided_by)
		VALUES($1,'curl -X POST http://x/api','[内置] 写类 HTTP 请求','approved','qa-user')`, id); err != nil {
		t.Fatal(err)
	}
	var rd struct {
		Approvals []struct {
			Rule string `json:"rule"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal(exportEN(t, s, id, "json", false).Body.Bytes(), &rd); err != nil {
		t.Fatal(err)
	}
	if len(rd.Approvals) == 0 {
		t.Fatal("seed approvals missing")
	}
	for _, a := range rd.Approvals {
		if cjkReportRe.MatchString(a.Rule) {
			t.Errorf("EN JSON approval rule must be English, got %q", a.Rule)
		}
	}
	// 中文导出仍保留 DB 原文(不得反向污染 zh 口径)。
	var zh struct {
		Approvals []struct {
			Rule string `json:"rule"`
		} `json:"approvals"`
	}
	req := httptest.NewRequest("GET", "/api/tasks/"+id+"/report?lang=zh&format=json", nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.exportReport(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &zh)
	found := false
	for _, a := range zh.Approvals {
		if a.Rule == "[内置] 写类 HTTP 请求" {
			found = true
		}
	}
	if !found {
		t.Error("zh JSON must keep the original builtin rule name")
	}
}

// TestTranslateSystemPromptCoversJSONValues: 提示词契约必须区分"JSON key/标识符
// 逐字保留"与"JSON 字符串值里的自然语言必须翻译" —— 线上 3 条顽固未译正是
// 模型把值内中文与人名当字面量保留造成的。人名/机构名要音译, 不得原样留汉字。
func TestTranslateSystemPromptCoversJSONValues(t *testing.T) {
	p := strings.ToLower(translateSystemPrompt)
	for _, want := range []string{"json keys", "string values", "transliterate", "no chinese"} {
		if !strings.Contains(p, want) {
			t.Errorf("translate system prompt must state the %q contract", want)
		}
	}
}

// TestCollectReportTextsHanOnly: 准入只认汉字 —— 纯英文/技术字面量不进
// 翻译管线(零 token 浪费), 中文数据层字段全覆盖。
func TestCollectReportTextsHanOnly(t *testing.T) {
	rd := enPunctCleanRD()
	if got := collectReportTexts(rd); len(got) != 0 {
		t.Errorf("English-only data must not enter translation, got %v", got)
	}
	rd.Title = "灰盒渗透"
	rd.Goal = "全面测试"
	rd.Result = "发现漏洞"
	rd.AuthzNote = "内部靶场"
	rd.Findings[0].Title = "竞态双重入账"
	rd.Findings[0].Detail = "余额翻倍"
	rd.Findings[0].Evidence = "响应：成功"
	rd.Findings[0].ContradictionNote = "与流量矛盾"
	rd.Assets = append(rd.Assets, reportAsset{Kind: "note", Value: "演示账号", Meta: "密码说明"})
	rd.Coverage.ModulesGap = []string{"资金模块"}
	rd.Traffic.DenyReason["越界拦截"] = 1
	got := collectReportTexts(rd)
	want := map[string]bool{
		"灰盒渗透": true, "全面测试": true, "发现漏洞": true, "内部靶场": true,
		"竞态双重入账": true, "余额翻倍": true, "响应：成功": true, "与流量矛盾": true,
		"演示账号": true, "密码说明": true, "资金模块": true, "越界拦截": true,
	}
	if len(got) != len(want) {
		t.Fatalf("collected %d texts, want %d: %v", len(got), len(want), got)
	}
	for _, s := range got {
		if !want[s] {
			t.Errorf("unexpected text collected: %q", s)
		}
	}
}

// TestApplyReportTranslationsEvidenceKeepsOriginal: 证据翻译后必须附原文
// 尾注(靶机响应是取证事实); 三分区值拷贝同步翻译。
func TestApplyReportTranslationsEvidenceKeepsOriginal(t *testing.T) {
	rd := enPunctCleanRD()
	rd.Findings[0].Title = "竞态双重入账"
	rd.Findings[0].Evidence = "POST /api/x -> 200 响应：成功"
	rd.Confirmed = []reportFinding{rd.Findings[0]}
	tr := map[string]string{
		"竞态双重入账":                   "Race double-credit",
		"POST /api/x -> 200 响应：成功": "POST /api/x -> 200 response: ok",
	}
	applyReportTranslations(rd, tr)
	if rd.Findings[0].Title != "Race double-credit" || rd.Confirmed[0].Title != "Race double-credit" {
		t.Error("partition copies must be translated in sync")
	}
	ev := rd.Findings[0].Evidence
	if !strings.Contains(ev, "response: ok") || !strings.Contains(ev, "响应：成功") ||
		!strings.Contains(ev, "[Original target response") {
		t.Errorf("evidence must keep verbatim original with marker: %q", ev)
	}
	// 未译条目原样保留。
	rd2 := enPunctCleanRD()
	rd2.Goal = "未翻译目标"
	applyReportTranslations(rd2, map[string]string{})
	if rd2.Goal != "未翻译目标" {
		t.Error("missing translation must preserve original")
	}
}

// TestApplyReportTranslationsDismissedPartition: #204 新增的 Dismissed(人工驳回)
// 分区必须与 Confirmed/Negative/Review 一样同步翻译 —— 否则 EN 报告里被驳回的
// 中文标题原样泄漏(线上实证: "注册接口允许单引号与连字符用户名" 未译)。
// 通用契约: 任何分区副本都不得落后于 Findings 主表的翻译。
func TestApplyReportTranslationsDismissedPartition(t *testing.T) {
	rd := enPunctCleanRD()
	rd.Findings[0].Title = "注册接口允许单引号与连字符用户名"
	rd.Findings[0].Detail = "注册成功不等于漏洞：未观察到注入。"
	rd.Findings[0].Evidence = "REGISTER \"inq'xwkmiz\" -> 302 响应：重定向 /login"
	rd.Findings[0].Status = "false_positive"
	rd.Dismissed = []reportFinding{rd.Findings[0]}
	tr := map[string]string{
		"注册接口允许单引号与连字符用户名":                    "Registration accepts single-quote and hyphen usernames",
		"注册成功不等于漏洞：未观察到注入。":                  "Successful registration is not a vulnerability: no injection observed.",
		"REGISTER \"inq'xwkmiz\" -> 302 响应：重定向 /login": "REGISTER \"inq'xwkmiz\" -> 302 response: redirect /login",
	}
	applyReportTranslations(rd, tr)
	if rd.Dismissed[0].Title != "Registration accepts single-quote and hyphen usernames" {
		t.Errorf("Dismissed partition title must be translated in sync: %q", rd.Dismissed[0].Title)
	}
	if rd.Dismissed[0].Detail != "Successful registration is not a vulnerability: no injection observed." {
		t.Errorf("Dismissed partition detail must be translated: %q", rd.Dismissed[0].Detail)
	}
	if rd.Findings[0].Title != rd.Dismissed[0].Title {
		t.Error("Findings master and Dismissed copy must stay in sync")
	}
	ev := rd.Dismissed[0].Evidence
	if !strings.Contains(ev, "response: redirect") || !strings.Contains(ev, "响应：重定向") ||
		!strings.Contains(ev, evidenceOriginalMarker) {
		t.Errorf("Dismissed evidence must keep verbatim original with marker: %q", ev)
	}
	// 标点归一同样覆盖 Dismissed: 已译文本(无汉字)里的全角括号转 ASCII。
	rd2 := enPunctCleanRD()
	rd2.Dismissed = []reportFinding{{Title: "Dismissed（human review）", Status: "false_positive"}}
	normalizeReportPunct(rd2, map[string]string{})
	if strings.Contains(rd2.Dismissed[0].Title, "（") || strings.Contains(rd2.Dismissed[0].Title, "）") {
		t.Errorf("Dismissed fullwidth punct must be normalized: %q", rd2.Dismissed[0].Title)
	}
}

// TestSplitTranslateBatches: 字节预算分批; 超预算单条独立成批不丢。
func TestSplitTranslateBatches(t *testing.T) {
	long := strings.Repeat("长", 4000) // 12000 字节 > 6000 预算
	texts := []string{"短一", long, "短二", "短三"}
	batches := splitTranslateBatches(texts)
	total := 0
	for _, b := range batches {
		size := 0
		for _, s := range b {
			size += len(s)
			total++
		}
		if len(b) > 1 && size > translateBatchBytes {
			t.Errorf("multi-item batch exceeds budget: %d", size)
		}
	}
	if total != len(texts) {
		t.Errorf("batches lost texts: %d != %d", total, len(texts))
	}
}

var _ = time.Now // 保持 import 与夹具一致
