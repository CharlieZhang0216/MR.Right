package server

// report_i18n.go —— 报告数据层双语(2026-11-30)。
//
// 背景: ?lang=en 此前只切换标签结构体(reportLabels), 数据层字段
// (标题/目标/结论/发现/证据/资产/覆盖)原样输出 DB 中文 —— worker/planner
// 用中文回写, 客户拿到的"英文报告"实为中英混排。
//
// 设计(通用可复用, 零靶机特化, 不硬编码词表):
//  1. 准入: 只翻译含汉字(CJK ideograph)的字符串; 纯英文/技术字面量原样。
//  2. 引擎: 复用多模型池(s.llmProvider), 批量 JSON 翻译, 按内容 sha256
//     缓存到 report_translations —— 同一文本跨任务/跨导出只烧一次 token。
//  3. 预算: 每批输入 ≤6KB、输出上限 8000(长思考模型 reasoning 占额度,
//     P2-13/14 教训), 提示词带输出预算契约; 截断/坏 JSON 对半拆分重试一次。
//  4. 诚实降级: 池不可用/翻译失败/返回仍含汉字 → 保留原文, 报告顶部与
//     JSON 契约显式标注未译条数, 绝不静默混排、绝不丢数据。
//  5. 顺序: 在 buildReport(含 redact)之后翻译 —— 缓存键是脱敏后文本,
//     明文秘密不会进翻译缓存; 分区/修复建议判定仍基于原文(语义不漂移)。
//  6. 证据块: 靶机原文响应是取证事实, 翻译后附原文尾注(可复现性不丢)。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// evidenceOriginalMarker: 证据翻译后附原文尾注的标记(取证事实, 逐字保留)。
const evidenceOriginalMarker = "[Original target response / evidence text, verbatim for replay]"

// reportTranslatorRole: llm_usage 计量角色(成本归因可见)。
const reportTranslatorRole = "report_translator"

// 翻译批次参数: 输入字节预算控制单批规模; 输出上限给长思考模型留足额度。
// ★ 2026-11-30 线上实证: pro 在 8000 额度下首批 reasoning 6756 + JSON 4727
// 被拦腰截断(P2-14 形态), 16000 额度同批 64s 完成。翻译是机械任务, 输出
// 上限按"输入×2 + 思考余量"给足; 批字节预算收紧到 4000 控制单批时延。
const (
	translateBatchBytes = 4000
	translateMaxTokens  = 16000
	translateMaxDepth   = 2 // 坏输出对半拆分重试的深度上限
)

// reportI18nNote: 未译条数(0=全部已译或本就无中文)。JSON 外部契约字段。
// 渲染层据此在 EN 报告顶部出显式标注; >0 时绝不宣称"完整英文版"。
// (字段定义在 reportData; 这里只放管线。)

// translateReportData: EN 导出的数据层翻译入口。返回未译字符串条数。
// 任何失败都降级为"保留原文 + 计数", 不阻断导出。
func (s *Server) translateReportData(ctx context.Context, rd *reportData) int {
	// ★ 静态映射先行: 内置审批规则名(DB 存中文)已有确定性英文映射, 零 token
	// 且不该被模型改写。必须在数据层落地 —— 否则只有 HTML/MD 渲染层翻译,
	// JSON 契约的消费者仍拿到中文(三种格式口径必须一致)。
	applyStaticReportLabels(rd)
	texts := collectReportTexts(rd)
	if len(texts) == 0 {
		return 0
	}
	translations := s.reportTranslations(ctx, rd.TaskID, texts)
	applyReportTranslations(rd, translations)
	n := 0
	for _, t := range texts {
		if tr, ok := translations[t]; !ok || tr == "" || hasHan(tr) {
			n++
		}
	}
	// ★ 全角标点归一: LLM 常把汉字译了却留下 （）：， 等中文标点。
	// 数据层已译文本里的全角标点不是取证事实(是排版), 统一转 ASCII;
	// 未译文本(保留原文)与证据原文尾注不做归一 —— 那里汉字还在, 归一也没意义。
	normalizeReportPunct(rd, translations)
	rd.Untranslated = n
	return n
}

// fullwidthPunctMap: 全角/中文标点 → ASCII 排版等价。只用于已译数据文本。
var fullwidthPunctMap = map[rune]string{
	'（': " (", '）': ") ", '：': ": ", '，': ", ", '、': ", ",
	'；': "; ", '。': ". ", '！': "! ", '？': "? ",
	'“': `"`, '”': `"`, '‘': "'", '’': "'",
	'【': "[", '】': "] ", '《': `"`, '》': `"`,
	'％': "%", '＋': "+", '－': "-", '＝': "=", '／': "/",
}

var fullwidthPunctRe = regexp.MustCompile(`[\x{3000}-\x{303F}\x{FF01}-\x{FF60}\x{2018}\x{2019}\x{201C}\x{201D}]`)

// normalizePunct: 已译文本的全角标点归一(汉字残留的文本不动 —— 那是未译降级,
// 由 Untranslated 标注负责诚实呈现)。连续空格折叠, 首尾修剪。
func normalizePunct(s string) string {
	if hasHan(s) || !fullwidthPunctRe.MatchString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if rep, ok := fullwidthPunctMap[r]; ok {
			b.WriteString(rep)
		} else {
			b.WriteRune(r)
		}
	}
	out := b.String()
	for strings.Contains(out, "  ") {
		out = strings.ReplaceAll(out, "  ", " ")
	}
	out = strings.ReplaceAll(out, " )", ")")
	out = strings.ReplaceAll(out, "( ", "(")
	return strings.TrimSpace(out)
}

// normalizeReportPunct: 对已译数据字段做标点归一。证据原文尾注段跳过。
// tr 参数保留给未来按字段级溯源; 当前归一只看文本自身是否仍含汉字。
func normalizeReportPunct(rd *reportData, tr map[string]string) {
	_ = tr
	norm := func(s string) string { return normalizePunct(s) }
	rd.Title = norm(rd.Title)
	rd.Goal = norm(rd.Goal)
	rd.Result = norm(rd.Result)
	rd.AuthzNote = norm(rd.AuthzNote)
	normFinding := func(f reportFinding) reportFinding {
		f.Title = norm(f.Title)
		f.Detail = norm(f.Detail)
		f.ContradictionNote = norm(f.ContradictionNote)
		// 证据: 只归一译文头部, [Original ...] 尾注原样保留。
		if i := strings.Index(f.Evidence, evidenceOriginalMarker); i > 0 {
			f.Evidence = norm(f.Evidence[:i]) + f.Evidence[i:]
		} else {
			f.Evidence = norm(f.Evidence)
		}
		return f
	}
	for i := range rd.Findings {
		rd.Findings[i] = normFinding(rd.Findings[i])
	}
	for i := range rd.Confirmed {
		rd.Confirmed[i] = normFinding(rd.Confirmed[i])
	}
	for i := range rd.Negative {
		rd.Negative[i] = normFinding(rd.Negative[i])
	}
	for i := range rd.Review {
		rd.Review[i] = normFinding(rd.Review[i])
	}
	// ★ #204: Dismissed 分区同样做全角标点归一(与其余分区同一口径)。
	for i := range rd.Dismissed {
		rd.Dismissed[i] = normFinding(rd.Dismissed[i])
	}
	for i := range rd.Assets {
		rd.Assets[i].Value = norm(rd.Assets[i].Value)
		rd.Assets[i].Meta = norm(rd.Assets[i].Meta)
	}
	for i := range rd.Approvals {
		rd.Approvals[i].Rule = norm(rd.Approvals[i].Rule)
		rd.Approvals[i].Command = norm(rd.Approvals[i].Command)
	}
	normList := func(in []string) {
		for i, s := range in {
			in[i] = norm(s)
		}
	}
	normList(rd.Coverage.Covered)
	normList(rd.Coverage.Blocked)
	normList(rd.Coverage.Unexplored)
	normList(rd.Coverage.ZeroTrafficSurfaces)
	normList(rd.Coverage.ModulesTouched)
	normList(rd.Coverage.ModulesUntouched)
	normList(rd.Coverage.ModulesGap)
	if len(rd.Traffic.DenyReason) > 0 {
		nr := map[string]int{}
		for rsn, n := range rd.Traffic.DenyReason {
			nr[norm(rsn)] += n
		}
		rd.Traffic.DenyReason = nr
	}
}

// applyStaticReportLabels: 把已有确定性英文映射的字段在数据层就地替换。
// 目前只有内置审批规则名(RuleMap); 未来新增静态映射在此扩展。
// 映射是幂等的(英文值不在 map 的 key 里), 重复导出不会二次改写。
func applyStaticReportLabels(rd *reportData) {
	for i := range rd.Approvals {
		if v, ok := labelsEN.RuleMap[rd.Approvals[i].Rule]; ok {
			rd.Approvals[i].Rule = v
		}
	}
}

// collectReportTexts: 汇总数据层全部含汉字字符串(去重)。
// 只认汉字准入 —— 英文数据零成本直通, 不烧 token。
func collectReportTexts(rd *reportData) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		if !hasHan(s) {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(rd.Title)
	add(rd.Goal)
	add(rd.Result)
	add(rd.AuthzNote)
	for _, f := range rd.Findings {
		add(f.Title)
		add(f.Detail)
		add(f.Evidence)
		add(f.ContradictionNote)
		add(f.Remediation)
	}
	for _, a := range rd.Assets {
		// credential 值可能含中文备注, 但脱敏后才进翻译(管线在 redact 之后)。
		add(a.Value)
		add(a.Meta)
	}
	for _, ap := range rd.Approvals {
		// 内置规则已有 RuleMap 静态映射; 自定义规则名走 LLM。
		if _, ok := labelsEN.RuleMap[ap.Rule]; !ok {
			add(ap.Rule)
		}
		add(ap.Command)
	}
	cov := rd.Coverage
	for _, list := range [][]string{
		cov.Covered, cov.Blocked, cov.Unexplored, cov.ZeroTrafficSurfaces,
		cov.ModulesTouched, cov.ModulesUntouched, cov.ModulesGap,
	} {
		for _, s := range list {
			add(s)
		}
	}
	for rsn := range rd.Traffic.DenyReason {
		add(rsn)
	}
	return out
}

// reportTranslations: 缓存优先的批量翻译。返回 原文→译文(仅成功项)。
func (s *Server) reportTranslations(ctx context.Context, taskID string, texts []string) map[string]string {
	out := map[string]string{}
	hashes := make([]string, len(texts))
	byHash := map[string]string{}
	for i, t := range texts {
		h := sha256.Sum256([]byte(t))
		hashes[i] = hex.EncodeToString(h[:])
		byHash[hashes[i]] = t
	}
	// 1. 缓存命中(跨任务复用: 同一 finding 文本在重导出/汇总里不重复烧 token)。
	var miss []string
	if rows, err := s.pool.Query(ctx,
		`SELECT source_hash, translated FROM report_translations WHERE source_hash = ANY($1)`, hashes); err == nil {
		hit := map[string]string{}
		for rows.Next() {
			var h, tr string
			if rows.Scan(&h, &tr) == nil {
				hit[h] = tr
			}
		}
		rows.Close()
		for i, t := range texts {
			if tr, ok := hit[hashes[i]]; ok && tr != "" && !hasHan(tr) {
				out[t] = tr
			} else {
				miss = append(miss, t)
			}
		}
	} else {
		miss = texts
	}
	if len(miss) == 0 {
		return out
	}
	// 2. 未命中走池翻译。池不可用 → 全部降级(保留原文)。
	prov, err := s.llmProvider(ctx)
	if err != nil {
		return out
	}
	// ★ 并发受限的批次翻译: 串行 4 批 × pro 60-100s 会把首次导出拖到
	// 6min+; 3 路并发把墙钟压到 ~2 批时延。并发上限克制(翻译是导出路径
	// 的附加负载, 不能挤占渗透任务的模型额度/触发供应商限流)。
	const translateConcurrency = 3
	sem := make(chan struct{}, translateConcurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, batch := range splitTranslateBatches(miss) {
		wg.Add(1)
		sem <- struct{}{}
		go func(batch []string) {
			defer wg.Done()
			defer func() { <-sem }()
			got := s.translateBatch(ctx, prov, taskID, batch, 0)
			mu.Lock()
			defer mu.Unlock()
			for src, tr := range got {
				out[src] = tr
				h := sha256.Sum256([]byte(src))
				_, _ = s.pool.Exec(ctx, `
					INSERT INTO report_translations(source_hash, source, translated, model)
					VALUES($1,$2,$3,$4)
					ON CONFLICT (source_hash) DO UPDATE SET translated=EXCLUDED.translated, model=EXCLUDED.model, updated_at=now()`,
					hex.EncodeToString(h[:]), src, tr, reportTranslatorRole)
			}
		}(batch)
	}
	wg.Wait()
	return out
}

// splitTranslateBatches: 按输入字节预算贪心分批; 单条超预算的独立成批
// (证据长文本不能丢, 输出截断由拆分重试兜底)。
func splitTranslateBatches(texts []string) [][]string {
	var batches [][]string
	var cur []string
	size := 0
	for _, t := range texts {
		if len(cur) > 0 && size+len(t) > translateBatchBytes {
			batches = append(batches, cur)
			cur, size = nil, 0
		}
		cur = append(cur, t)
		size += len(t)
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// ★ 2026-11-30 线上实证校准: 旧提示词只说"JSON keys 逐字保留", 主模型把
// JSON **字符串值**里的中文(如 {"message":"模拟验证码已生成"})与人名也当成
// 取证字面量原样留下 —— 3 条证据/详情反复未译, 换模型才干净。契约必须把
// "结构/标识符逐字" 与 "值内自然语言必译" 分开写清, 并明确人名音译。
// 这是通用语言规则, 不含任何靶机词表。
const translateSystemPrompt = `You are a professional penetration-test report translator. Translate Chinese text into concise, idiomatic English used in security reports (industry terms: IDOR, race condition, account takeover, privilege escalation, etc.).
STRICT RULES:
1. Input is a JSON array of strings. Output ONLY a JSON array of strings with EXACTLY the same length and order. No prose, no markdown fences.
2. Preserve verbatim ONLY these: URLs, paths, IP:port, HTTP methods, parameter names, JSON keys, identifiers, code, credentials/tokens, numbers.
3. Natural-language text MUST be translated even when it sits inside JSON string values or an HTTP response body. Example: {"message":"模拟验证码已生成"} becomes {"message":"mock verification code generated"} — the key stays, the value is translated. Never treat Chinese prose inside a payload as a literal to keep.
4. Transliterate person names, organisation names and place names into Latin script (pinyin or the established English name); never leave them in Chinese characters.
5. NO Chinese characters may remain anywhere in your output. If a fragment looks untranslatable, render its meaning in English rather than copying it.
6. Keep each translation roughly the same length as the source; do not add commentary.
OUTPUT BUDGET: your entire reply must be the JSON array only. A truncated array kills the batch — brevity is mandatory.`

// translateBatch: 单批翻译。坏 JSON/截断 → 对半拆分重试(深度受限);
// 返回仍含汉字的条目视为失败(不入缓存, 走未译标注)。
func (s *Server) translateBatch(ctx context.Context, prov *llm.Pool, taskID string, batch []string, depth int) map[string]string {
	out := map[string]string{}
	if len(batch) == 0 {
		return out
	}
	payload, _ := json.Marshal(batch)
	// ★ 内容判据交给池: 结构合法但**任一条仍含汉字** → 整批换下一家模型。
	// 线上实证: 主模型把 JSON 值内中文/人名当字面量保留, 备模型同批干净译出;
	// 传输层看不出这种失败, 只有内容判据能触发 failover(不熔断、不本家重试)。
	accept := func(resp *llm.Response) bool {
		arr, ok := parseTranslateArray(resp.Text, len(batch))
		if !ok {
			return false
		}
		for _, tr := range arr {
			if strings.TrimSpace(tr) == "" || hasHan(tr) {
				return false
			}
		}
		return true
	}
	resp, err := prov.CompleteAccept(ctx, translateSystemPrompt,
		[]llm.Message{{Role: "user", Content: string(payload)}}, translateMaxTokens, accept)
	if err != nil {
		// 全链都不合格/不可用: 对半拆分再试一次(截断形态下小批更容易成功),
		// 深度受限; 仍不行则该批降级为保留原文 + 未译计数。
		if depth < translateMaxDepth && len(batch) > 1 && ctx.Err() == nil {
			mid := len(batch) / 2
			for k, v := range s.translateBatch(ctx, prov, taskID, batch[:mid], depth+1) {
				out[k] = v
			}
			for k, v := range s.translateBatch(ctx, prov, taskID, batch[mid:], depth+1) {
				out[k] = v
			}
		}
		return out
	}
	s.recordLLMUsage(ctx, taskID, reportTranslatorRole, resp.Model, resp.Usage)
	arr, ok := parseTranslateArray(resp.Text, len(batch))
	if !ok {
		return out
	}
	for i, tr := range arr {
		tr = strings.TrimSpace(tr)
		// 判据已保证无汉字; 这里再挡一次, 绝不把不合格译文入缓存。
		if tr != "" && !hasHan(tr) {
			out[batch[i]] = tr
		}
	}
	return out
}

// parseTranslateArray: 解析翻译输出(容忍 markdown 围栏), 长度必须与输入一致。
// 长度不符 = 截断/偷懒凑数, 整批不可信。
func parseTranslateArray(raw string, want int) ([]string, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	var arr []string
	if json.Unmarshal([]byte(raw), &arr) != nil || len(arr) != want {
		return nil, false
	}
	return arr, true
}

// applyReportTranslations: 把译文写回数据层(含三分区值拷贝)。
// 证据块附原文尾注 —— 靶机响应原文是取证事实, 复测需要逐字对照。
func applyReportTranslations(rd *reportData, tr map[string]string) {
	get := func(s string) string {
		if v, ok := tr[s]; ok && v != "" && !hasHan(v) {
			return v
		}
		return s
	}
	ev := func(s string) string {
		v := get(s)
		if v != s && hasHan(s) {
			return v + "\n\n" + evidenceOriginalMarker + "\n" + s
		}
		return v
	}
	rd.Title = get(rd.Title)
	rd.Goal = get(rd.Goal)
	rd.Result = get(rd.Result)
	rd.AuthzNote = get(rd.AuthzNote)
	trFinding := func(f reportFinding) reportFinding {
		f.Title = get(f.Title)
		f.Detail = get(f.Detail)
		f.Evidence = ev(f.Evidence)
		f.ContradictionNote = get(f.ContradictionNote)
		f.Remediation = get(f.Remediation)
		return f
	}
	for i := range rd.Findings {
		rd.Findings[i] = trFinding(rd.Findings[i])
	}
	for i := range rd.Confirmed {
		rd.Confirmed[i] = trFinding(rd.Confirmed[i])
	}
	for i := range rd.Negative {
		rd.Negative[i] = trFinding(rd.Negative[i])
	}
	for i := range rd.Review {
		rd.Review[i] = trFinding(rd.Review[i])
	}
	// ★ #204: Dismissed(人工驳回)分区与其余分区同步翻译 —— 分区副本不得
	// 落后于 Findings 主表, 否则 EN 报告里被驳回的中文标题原样泄漏。
	for i := range rd.Dismissed {
		rd.Dismissed[i] = trFinding(rd.Dismissed[i])
	}
	for i := range rd.Assets {
		rd.Assets[i].Value = get(rd.Assets[i].Value)
		rd.Assets[i].Meta = get(rd.Assets[i].Meta)
	}
	for i := range rd.Approvals {
		if _, ok := labelsEN.RuleMap[rd.Approvals[i].Rule]; !ok {
			rd.Approvals[i].Rule = get(rd.Approvals[i].Rule)
		}
		rd.Approvals[i].Command = get(rd.Approvals[i].Command)
	}
	trList := func(in []string) []string {
		for i, s := range in {
			in[i] = get(s)
		}
		return in
	}
	rd.Coverage.Covered = trList(rd.Coverage.Covered)
	rd.Coverage.Blocked = trList(rd.Coverage.Blocked)
	rd.Coverage.Unexplored = trList(rd.Coverage.Unexplored)
	rd.Coverage.ZeroTrafficSurfaces = trList(rd.Coverage.ZeroTrafficSurfaces)
	rd.Coverage.ModulesTouched = trList(rd.Coverage.ModulesTouched)
	rd.Coverage.ModulesUntouched = trList(rd.Coverage.ModulesUntouched)
	rd.Coverage.ModulesGap = trList(rd.Coverage.ModulesGap)
	if len(rd.Traffic.DenyReason) > 0 {
		nr := map[string]int{}
		for rsn, n := range rd.Traffic.DenyReason {
			nr[get(rsn)] += n
		}
		rd.Traffic.DenyReason = nr
	}
}

// untranslatedNote: EN 报告顶部的诚实标注(未译>0 时)。
func untranslatedNote(n int) string {
	return fmt.Sprintf("⚠ %d text segment(s) are not translated (translation service unavailable or incomplete); the original Chinese is preserved verbatim in place. Re-export later to retry — translations are cached.", n)
}

// translateContext: 翻译独立于请求 ctx 的总预算(大报告多批串行)。
// 请求断开不中断已烧 token 的批次落缓存; 上限防失控。
// ★ 线上实证: pro 单批 ~60-100s, 4 批串行 + 拆分重试可达 6-8min;
// 120s 总预算会在第 2 批中途掐断(首批成功落缓存、其余全降级)。
// 放宽到 8min; 缓存让后续导出秒回, 首次慢是翻译的固有成本。
func translateContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 8*time.Minute)
}
