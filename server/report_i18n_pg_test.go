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
