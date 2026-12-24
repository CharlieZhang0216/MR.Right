package server

// recon.go —— 通用侦察信号提取(ADR-013: 业务门槛感知覆盖)。
//
// 设计原则: 全部信号从 egress 留痕(真实请求/响应)确定性提取, 零 LLM 成本,
// 零靶机特化 —— 不硬编码任何具体应用的业务词汇。三类信号:
//
//  1. gate(前置门槛): 4xx 拒绝中携带"可爬升前置条件"的响应。
//     判定依据是通用语义类别(等级/余额/库存/状态/资格/票证/限频), 用多语言
//     关键词族匹配, 而非具体文案。门槛是"未覆盖"信号: 被门槛挡住的攻击面
//     不等于已验证安全, planner 必须派"补前置"意图而不是放弃。
//
//  2. param-variant(上下文参数变体): 前端 JS/HTML 与真实流量中出现的
//     查询参数/请求体开关(scene/purpose/receipt/...任意名字)。同一端点带
//     不同上下文参数可能走不同校验分支 —— 这是组合业务缺陷的常见藏身处。
//     提取的是"参数名+观测值", 不预设哪个值有问题。
//
//  3. entry(隐藏入口): 前端零链接但真实存在的页面/路由(admin 面板等)。
//     由内置 entry-probe 工具字典探测产生, 经流量留痕自动入库。
//
// 提取在 internalTraffic 入库时同步执行(幂等 upsert 到 assets), planner
// buildSituation 与 worker knownContext 消费。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ---------- 1. 前置门槛提取 ----------

// gateClass: 通用门槛语义类别 → 多语言关键词族。
// 匹配对象是 4xx 响应体(错误文案), 命中即认为该端点存在可爬升前置。
// 关键词族覆盖中/英常见表述; 新应用无需改代码 —— 只要错误文案落入任一
// 语义类别即可被识别。未命中任何类别的 4xx 不产生 gate(避免噪声)。
var gateClasses = []struct {
	Class string
	Hint  string // 给 planner 的通用爬升建议(不含靶机词汇)
	Kws   []string
}{
	// 注: 类别按特异性排序 —— ticket/eligibility/reservation 先于泛化的 state,
	// 避免"结算凭证已失效"被 state 的"已失效"抢先命中。
	{"ticket", "locate where the required token/ticket/voucher is legitimately issued (workspace config, preview step, prior response) and carry it, then retry",
		[]string{"凭证", "票证", "令牌", "结算凭证", "重试凭证", "ticket", "voucher", "checkout.*invalid", "retry.*required", "token.*required", "invalid.*token"}},
	{"eligibility", "satisfy the eligibility precondition (assessment, verification, binding, prior purchase) through the normal flow, then retry",
		[]string{"风险", "测评", "问卷", "实名", "认证", "绑定", "资格", "适当性", "risk", "assessment", "questionnaire", "verified", "kyc", "eligib", "suitab", "not.*eligible"}},
	{"reservation", "obtain the required reservation/appointment/booking through the normal flow, then retry",
		[]string{"预约", "预订", "预约记录", "reservation", "booking", "appointment", "not reserved"}},
	{"tier", "reach the required membership/loyalty tier through normal business activity (complete purchases/transactions that grant growth/points), then retry",
		[]string{"银卡", "金卡", "黑金", "白金", "钻石", "会员等级", "等级不足", "需要.*卡", "及以上", "tier", "membership level", "loyalty tier", "gold", "silver", "platinum", "diamond", "requires.*level"}},
	{"balance", "accumulate the required balance/points/credits through normal flows (or find a way to inflate them), then retry",
		[]string{"积分不足", "余额不足", "点数不足", "金币不足", "insufficient", "not enough", "balance", "points required", "credit"}},
	{"stock", "wait for restock or target a different in-stock object; stock gates may themselves be raceable",
		[]string{"已抢完", "已兑完", "售罄", "库存不足", "缺货", "sold out", "out of stock", "no stock", "quota", "额度不足"}},
	{"throttle", "the endpoint IS rate-limited on this path — but check sibling paths/purposes/contexts that may skip the limiter",
		[]string{"过于频繁", "稍后再试", "限频", "too many", "rate limit", "throttl", "slow down"}},
	{"state", "drive the object through its normal lifecycle to the required state first (create->pay->ship->complete etc.), then retry the out-of-order action",
		[]string{"尚未", "暂不能", "不能支付", "状态", "已失败", "已过期", "已失效", "请先", "先完成", "先预约", "not yet", "cannot.*current state", "invalid state", "already", "expired", "must.*first", "please.*first"}},
}

// gateSignal: 一条从流量中提取的门槛信号。
type gateSignal struct {
	Endpoint string // method + path(去 query, 归一化动态段)
	Class    string
	Message  string // 原始拒绝文案(截断)
	Status   int
}

// 动态路径段归一化: 对象 id 段 → {id}, 让同端点不同对象聚合成一条 gate。
// 核心启发式(通用, 不依赖具体前缀): 含数字的段几乎都是对象实例
// (ORD-fdbaaa7af65e828bc6 / 12345 / flash-demo-gold 无数字则靠多连字符),
// 纯字母+单连字符的段是固定路由名(flash-sales / send-code / points-mall)。
// 规则:
//   - 纯数字(任意长度)
//   - 长 hex(≥8)
//   - 含 ≥1 个数字且长度≥6(捕获 ORD-…/HD_…/u_… 等带数字 id)
//   - 含 ≥2 个连字符且长度≥10(捕获 flash-demo-gold 这类无数字对象 slug)
//
// 纯字母短段(me/orders/api)与单连字符路由名(flash-sales/send-code)保留。
// 语言级空值字面量(worker 脚本把 None/null/undefined 插值进 URL)同样视为
// 未取到真实 id 的动态段 → {id}, 避免伪 gate/伪端点分裂聚合、诱导无效重试。
var (
	dynamicHex = regexp.MustCompile(`^[0-9a-f]{8,}$`)
	dynamicNum = regexp.MustCompile(`^[0-9]+$`)
	hasDigit   = regexp.MustCompile(`[0-9]`)
	nullLits   = map[string]bool{
		"none": true, "null": true, "undefined": true,
		"nil": true, "nan": true, "<nil>": true,
	}
)

func normalizePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		if nullLits[strings.ToLower(s)] {
			segs[i] = "{id}"
			continue
		}
		hyphens := strings.Count(s, "-")
		if dynamicNum.MatchString(s) || dynamicHex.MatchString(s) ||
			(len(s) >= 6 && hasDigit.MatchString(s)) || (hyphens >= 2 && len(s) >= 10) {
			segs[i] = "{id}"
		}
	}
	return "/" + strings.Join(segs, "/")
}

// extractGate: 从一条 4xx 流量提取门槛信号; 无信号返回 nil。
// 只处理 4xx(400/401/403/409/429 等) —— 5xx 是故障不是门槛, 2xx 无拒绝。
func extractGate(method, rawURL string, status int, respBody string) *gateSignal {
	if status < 400 || status >= 500 || respBody == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	// 空对象/未替换模板是构造错误，不能产生可爬升业务门槛。
	if isStaticPath(u.Path) || invalidCoveragePath(u.Path) {
		return nil
	}
	body := strings.ToLower(respBody)
	for _, gc := range gateClasses {
		for _, kw := range gc.Kws {
			matched := false
			if strings.Contains(kw, ".*") {
				if re, err := regexp.Compile(kw); err == nil {
					matched = re.MatchString(body)
				}
			} else {
				matched = strings.Contains(body, kw)
			}
			if matched {
				return &gateSignal{
					Endpoint: strings.ToUpper(method) + " " + normalizePath(u.Path),
					Class:    gc.Class,
					Message:  truncateStr(respBody, 160),
					Status:   status,
				}
			}
		}
	}
	return nil
}

func isStaticPath(p string) bool {
	for _, ext := range []string{".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".ico", ".woff", ".woff2", ".map", ".html"} {
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return true
		}
	}
	return p == "/" || p == ""
}

func isFrontendResource(p string) bool {
	p = strings.ToLower(p)
	return p == "/" || strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".html")
}

// invalidCoveragePath 必须在 normalizePath 前运行；归一化只负责聚合，
// 不能把脚本空值或未替换模板升级为真实对象证据。
func invalidCoveragePath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || strings.Contains(p, "//") {
		return true
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		seg = strings.ToLower(seg)
		if nullLits[seg] || seg == "placeholder" || strings.ContainsAny(seg, "{}<>") || strings.HasPrefix(seg, ":") {
			return true
		}
	}
	return false
}

// coverageRequest 保留实际请求证据及已完成非建模意图的归属。
// 空 Objective(建模/失败/未归属流量)可以做正向对照，不能证明测试维度。
type coverageRequest struct {
	Method, URL, ReqBody, RespBody, Objective string
	AuthContext                               string // egress-authenticated digest or explicit anonymous; empty means unknown
	Status                                    int
	Denied                                    bool
}

func (s *Server) loadCoverageRequests(ctx context.Context, taskID string) ([]coverageRequest, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.method, t.url, t.status_code, t.denied, coalesce(t.req_body,''),
		       coalesce(t.resp_body,''), coalesce(i.objective,''), coalesce(t.auth_context,'')
		FROM traffic t LEFT JOIN intents i ON i.id=t.intent_id AND i.task_id=t.task_id
		  AND i.status='done' AND i.mode<>'model'
		WHERE t.task_id=$1 AND t.source='egress'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var requests []coverageRequest
	for rows.Next() {
		var r coverageRequest
		if err := rows.Scan(&r.Method, &r.URL, &r.Status, &r.Denied, &r.ReqBody, &r.RespBody, &r.Objective, &r.AuthContext); err != nil {
			return nil, err
		}
		requests = append(requests, r)
	}
	return requests, rows.Err()
}

func (r coverageRequest) path() string {
	u, err := url.Parse(r.URL)
	if r.Denied || err != nil || invalidCoveragePath(u.Path) || isStaticPath(u.Path) {
		return ""
	}
	return u.Path
}

func splitModelEndpoint(ep string) (method, path string) {
	parts := strings.Fields(ep)
	if len(parts) == 2 {
		return strings.ToUpper(parts[0]), cleanFrontendPath(parts[1])
	}
	return "", cleanFrontendPath(ep)
}

func writeCoverageMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func requestMatchesEndpoint(r coverageRequest, method, path string) bool {
	p := r.path()
	return p != "" && (method == "" || strings.EqualFold(r.Method, method)) && templateEndpointMatch(p, path)
}

// plausibleCoverageResponse 区分真实业务/权限拒绝与404/405/故障/代理拒绝。
// 4xx只表示一次可解释的测试尝试，不单独证明完整覆盖。
func plausibleCoverageResponse(r coverageRequest, dim string) bool {
	if r.path() == "" || (!writeCoverageMethod(r.Method) && !strings.EqualFold(r.Method, "GET")) {
		return false
	}
	if r.Status >= 200 && r.Status < 300 {
		return true
	}
	if r.RespBody == "" {
		return false
	}
	if dim == "authz" && (r.Status == 401 || r.Status == 403) {
		return true
	}
	if r.Status == 400 || r.Status == 409 || r.Status == 422 {
		return true
	}
	return r.Status == 403 && extractGate(r.Method, r.URL, r.Status, r.RespBody) != nil
}

// ---------- 2. 上下文参数变体提取 ----------

// paramVariant: 观测到的上下文开关(参数名 → 值集合 + 出现位置)。
type paramVariant struct {
	Name      string
	Values    []string
	Where     string   // "frontend" | "traffic"
	Path      string   // 关联端点(traffic 来源时)
	Endpoints []string // 共现端点(frontend 来源时: 匹配位置附近的 API 调用)
}

// 前端 JS/HTML 中的参数开关提取:
//   - URL query 字面量:  ?scene=flash / &purpose=login / ?receipt=1
//   - 对象字面量键值:    scene: 'flash-review' / purpose: "forgot"
//   - URLSearchParams.set/append('name','value')
//
// 通用性: 不预设参数名白名单 —— 任何出现在前端代码里的 query/body 开关都提取。
// 过滤掉明显非业务开关的噪声(纯数字分页/缓存戳等)由消费侧按需处理。
var (
	reQueryLiteral = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})=([a-zA-Z0-9_-]{1,40})`)
	reObjectKV     = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_]{1,30})\s*:\s*['"]([a-zA-Z0-9_-]{1,40})['"]`)
	// .set('name','value') / .append("name","value") / .set('name', 1)
	// 不锚定 searchParams 变量名(任意 URLSearchParams 实例), 兼容数字值。
	reSearchParams = regexp.MustCompile(`\.(?:set|append)\(\s*['"]([a-zA-Z_][a-zA-Z0-9_]{1,30})['"]\s*,\s*['"]?([a-zA-Z0-9_-]{1,40})['"]?\s*\)`)
)

// 前端噪声键: 框架/样式/埋点常见, 不是业务上下文开关。
var frontendNoiseKeys = map[string]bool{
	"version": true, "v": true, "t": true, "ts": true, "timestamp": true,
	"cache": true, "nocache": true, "lang": true, "locale": true, "theme": true,
	"color": true, "width": true, "height": true, "size": true, "type": true,
	"class": true, "id": true, "key": true, "value": true, "name": true,
	"src": true, "href": true, "rel": true, "media": true, "charset": true,
	"content": true, "http": true, "https": true, "utf": true, "data": true,
}

// extractFrontendVariants: 从前端资源响应体提取参数变体。
// ★ 共现端点映射: 每个变体保留其匹配位置附近的 API 调用路径 ——
// "scene=flash 出现在哪个端点的调用上下文里"比"scene 有哪些值"更能
// 指导 worker 把变体打到正确端点(而非随便找个端点试)。
func extractFrontendVariants(body string) []paramVariant {
	if len(body) < 32 {
		return nil
	}
	seen := map[string]map[string]bool{}    // name -> values
	nearEPs := map[string]map[string]bool{} // name -> 共现端点
	add := func(name, val string, pos int) {
		if frontendNoiseKeys[strings.ToLower(name)] || len(val) == 0 {
			return
		}
		if seen[name] == nil {
			seen[name] = map[string]bool{}
		}
		seen[name][val] = true
		for _, ep := range nearbyAPIEndpoints(body, pos) {
			if nearEPs[name] == nil {
				nearEPs[name] = map[string]bool{}
			}
			nearEPs[name][ep] = true
		}
	}
	for _, m := range reQueryLiteral.FindAllStringSubmatchIndex(body, 200) {
		add(body[m[2]:m[3]], body[m[4]:m[5]], m[0])
	}
	for _, m := range reObjectKV.FindAllStringSubmatchIndex(body, 400) {
		add(body[m[2]:m[3]], body[m[4]:m[5]], m[0])
	}
	for _, m := range reSearchParams.FindAllStringSubmatchIndex(body, 100) {
		add(body[m[2]:m[3]], body[m[4]:m[5]], m[0])
	}
	var out []paramVariant
	for name, vals := range seen {
		vs := make([]string, 0, len(vals))
		for v := range vals {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		if len(vs) > 6 {
			vs = vs[:6]
		}
		var eps []string
		for ep := range nearEPs[name] {
			eps = append(eps, ep)
		}
		sort.Strings(eps)
		if len(eps) > 4 {
			eps = eps[:4]
		}
		out = append(out, paramVariant{Name: name, Values: vs, Where: "frontend", Endpoints: eps})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

// ---------- 2b. 业务面提取与配额 ----------

// reFrontendAPI: 前端代码中的 API 路径字面量(引号/反引号起始, 兼容模板串)。
// 只取 /api/ 前缀 —— 这是 SPA 前端调用后端的最通用约定; 非 /api/ 前缀的
// 应用由端点枚举与流量留痕兜底, 不在此预设。
// ★ 捕获范围含模板插值 ${…} 与字符串拼接 '+var+' 段 —— 否则
// `/api/orders/${id}/confirm` 会在插值处截断只剩 /api/orders, 丢失动作段。
var reFrontendAPI = regexp.MustCompile("['\"`](/api/[a-zA-Z0-9_./-]{1,120})")

// reTemplateFull: 模板串完整路径(含 ${…} 插值段), 如 `/api/orders/${id}/confirm`。
// 用否定字符类 [^`] 取到闭合反引号为止 —— 兼容 ?query、${} 与任意路由字符。
var reTemplateFull = regexp.MustCompile("`(/api/[^`]{1,200})`")

// reTemplateSeg: 模板插值 ${…} → {id}(与 normalizePath 的动态段语义一致)。
var reTemplateSeg = regexp.MustCompile(`\$\{[^}]{1,60}\}`)

// cleanFrontendPath: 把前端路径字面量归一为可与流量比对的形式。
// 去 query/fragment → 插值段归一 → 动态段归一。
func cleanFrontendPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = reTemplateSeg.ReplaceAllString(p, "{id}")
	return normalizePath(p)
}

// nearbyAPIEndpoints: 返回 pos 附近(前 400 / 后 200 字节窗口)的 API 端点。
// 窗口不对称: 前端常见 `api('/api/x', {body:{scene:...}})` 调用在前、参数在后;
// 也兼容 `const q='?scene=flash'; fetch('/api/orders/'+id+q)` 参数在前。
func nearbyAPIEndpoints(body string, pos int) []string {
	lo := pos - 400
	if lo < 0 {
		lo = 0
	}
	hi := pos + 200
	if hi > len(body) {
		hi = len(body)
	}
	var out []string
	seen := map[string]bool{}
	add := func(ep string) {
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	for _, m := range reFrontendAPI.FindAllStringSubmatch(body[lo:hi], 8) {
		add(normalizePath(m[1]))
	}
	for _, m := range reTemplateFull.FindAllStringSubmatch(body[lo:hi], 8) {
		add(cleanFrontendPath(m[1]))
	}
	return out
}

// extractFrontendSurfaces: 从前端资源提取业务面(API 一级路由段)。
// 面 = /api/<segment> —— 比单端点粗、比整站细, 是"预算配额"的自然粒度:
// 每个面至少应被一条意图触达, 否则该面的缺陷整体失明。
func extractFrontendSurfaces(body string) []string {
	seen := map[string]bool{}
	for _, m := range reFrontendAPI.FindAllStringSubmatch(body, 400) {
		segs := strings.Split(strings.Trim(m[1], "/"), "/")
		if len(segs) >= 2 && segs[0] == "api" && segs[1] != "" {
			seen["/api/"+segs[1]] = true
		}
	}
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// extractFrontendEndpoints: 从前端资源确定性提取完整 API 端点路径(含动作段)。
// ★ 第⑧项修复(发现层去 LLM 化): 与 extractFrontendSurfaces 只取一级段不同,
// 这里保留完整路径 —— `/api/recharges/${id}/complete` 归一为
// `/api/recharges/{id}/complete`, 动作段(complete/redeem/review/forgot)不丢。
// 背景: demo-wealth 三次回归 LLM 建模分别识别 11/4/7 模块, run-A 漏掉 holdings
// 模块 → redeem 双花整条链零派单; 而同一份 app.js 用正则必然提取出全部引用。
// 发现层的完备性不应取决于 LLM 建模手感 —— 前端代码是客观事实, 确定性提取。
func extractFrontendEndpoints(body string) []string {
	seen := map[string]bool{}
	add := func(p string) {
		p = cleanFrontendPath(p)
		segs := strings.Split(strings.Trim(p, "/"), "/")
		// 至少 /api/<面> 两段; 过滤纯静态/超长噪声。
		if len(segs) >= 2 && segs[0] == "api" && len(p) <= 160 && !isStaticPath(p) {
			seen[p] = true
		}
	}
	for _, m := range reFrontendAPI.FindAllStringSubmatch(body, 600) {
		add(m[1])
	}
	for _, m := range reTemplateFull.FindAllStringSubmatch(body, 600) {
		add(m[1])
	}
	var out []string
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// unexploredSurfaces: 前端引用但真实流量从未触达的业务面。
// 判定依据是 egress 留痕(ground truth), 不是意图文本关键词 ——
// "意图里提过 holdings"≠"真的打过 holdings"。这是面配额的硬信号。
func (s *Server) unexploredSurfaces(ctx context.Context, taskID string) []string {
	// ★ not-applicable(P0): 凭证据声明不存在的业务面不再计硬缺口。
	na := s.activeDispositions(ctx, taskID)
	var surfaces []string
	if rows, err := s.pool.Query(ctx, `
		SELECT value FROM assets WHERE task_id=$1 AND kind='surface' ORDER BY value LIMIT 40`, taskID); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				if _, ok := na["surface:"+v]; ok {
					continue
				}
				surfaces = append(surfaces, v)
			}
		}
		rows.Close()
	}
	if len(surfaces) == 0 {
		return s.unexploredActions(ctx, taskID)
	}
	touched := map[string]bool{}
	requests, _ := s.loadCoverageRequests(ctx, taskID)
	for _, r := range requests {
		if r.path() == "" || r.Status < 200 || r.Status >= 300 {
			continue
		}
		segs := strings.Split(strings.Trim(r.path(), "/"), "/")
		if len(segs) >= 2 && segs[0] == "api" {
			touched["/api/"+segs[1]] = true
		}
	}
	var out []string
	for _, sf := range surfaces {
		if !touched[sf] {
			out = append(out, sf)
		}
	}
	// ★ 第⑧项: 端点级未触达(面级配额的细化)。"GET 列表 200"≠"测过该面" ——
	// run-A holdings 面 5 条流量全是列表 GET, redeem 动作 POST=0, 面级
	// 判定却算已触达, 双花链零派单。这里把前端引用的【写动作端点】
	// (redeem/complete/review/approve/…)与真实流量按归一路径比对,
	// 从未被打过的动作端点列为硬缺口, 交 planner 强制派单。
	out = append(out, s.unexploredActions(ctx, taskID)...)
	return out
}

// reActionSeg: 业务动作段(状态迁移/资金操作/审批类)。通用动词表, 不绑靶机。
var reActionSeg = regexp.MustCompile(`(?i)^(redeem|complete|retry|review|approve|reject|confirm|cancel|refund|withdraw|transfer|claim|activate|finalize|settle|submit|verify|reset|revoke|release|ship|close|reopen|pay|credit|debit|add|purchase|buy|checkout|upload|export|import|restore|renew|upgrade|downgrade|assign|escalate)$`)

// unexploredActions: 前端引用但真实流量从未触达的动作端点(归一路径级)。
// 只认【动作段】端点 —— 列表/详情 GET 被枚举工具扫过不代表业务流被测过。
// 比对用 normalizePath 归一(动态段→{id}), 与前端提取同构。
func (s *Server) unexploredActions(ctx context.Context, taskID string) []string {
	rows, err := s.pool.Query(ctx, `
		SELECT value FROM assets WHERE task_id=$1 AND kind='frontend-endpoint' ORDER BY value LIMIT 120`, taskID)
	if err != nil {
		return nil
	}
	// ★ not-applicable(P0): 已被证据关闭的业务面下的动作端点不再计硬缺口。
	na := s.activeDispositions(ctx, taskID)
	var candidates []string
	for rows.Next() {
		var v string
		if rows.Scan(&v) != nil {
			continue
		}
		if dispositionCoversEndpoint(na, v) {
			continue
		}
		candidates = append(candidates, v)
	}
	rows.Close()
	requests, _ := s.loadCoverageRequests(ctx, taskID)
	return actionCoverageGaps(candidates, s.loadAppModel(ctx, taskID), requests)
}

// actionCoverageGaps: 每个声明方法独立检查；无方法引用保守要求写方法。
// 只有完成非建模意图的请求能清动作，建模/失败/未归属请求只能做对照。
// 真实4xx尝试需独立的同具体对象/方法成功对照，不表示其他维度已测或安全。
func actionCoverageGaps(candidates []string, m *appModel, requests []coverageRequest) []string {
	var out []string
	seen := map[string]bool{}
	for _, candidate := range candidates {
		declaredMethod, path := splitModelEndpoint(candidate)
		action := false
		for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
			action = action || reActionSeg.MatchString(seg)
		}
		if !action {
			continue
		}
		methods := map[string]bool{}
		if declaredMethod != "" {
			methods[declaredMethod] = true
		} else if m != nil {
			for _, mod := range m.Modules {
				for _, ep := range mod.Endpoints {
					method, p := splitModelEndpoint(ep)
					if p == path && method != "" {
						methods[method] = true
					}
				}
			}
		}
		if len(methods) == 0 {
			methods[""] = true // path-only, any write method; never substitute for a declared method
		}
		var ordered []string
		for method := range methods {
			ordered = append(ordered, method)
		}
		sort.Strings(ordered)
		for _, method := range ordered {
			key := strings.TrimSpace(method + " " + path)
			if seen[key] {
				continue
			}
			seen[key] = true
			tested := false
			for i, r := range requests {
				if strings.TrimSpace(r.Objective) == "" || method == "" && !writeCoverageMethod(r.Method) {
					continue
				}
				if !requestMatchesEndpoint(r, method, path) || !plausibleCoverageResponse(r, "logic") {
					continue
				}
				if r.Status < 300 || hasPositiveControl(requests, i) {
					tested = true
					break
				}
			}
			if !tested {
				out = append(out, key+" (frontend action endpoint, no completed test with valid method/object/response evidence — dispatch an action intent with a positive control)")
			}
		}
	}
	return out
}

func hasPositiveControl(requests []coverageRequest, testIndex int) bool {
	for i, r := range requests {
		if i != testIndex && r.Status >= 200 && r.Status < 300 && sameCoverageObject(requests[testIndex], r) {
			return true
		}
	}
	return false
}

// 对照不能跨归一化{id}、主机或方法；query输入另行比较。
func sameCoverageObject(a, b coverageRequest) bool {
	if a.path() == "" || a.path() != b.path() || !strings.EqualFold(a.Method, b.Method) {
		return false
	}
	au, aerr := url.Parse(a.URL)
	bu, berr := url.Parse(b.URL)
	return aerr == nil && berr == nil && strings.EqualFold(au.Scheme, bu.Scheme) && strings.EqualFold(au.Host, bu.Host) && au.User.String() == bu.User.String()
}

// extractTrafficVariants: 从真实请求 URL query 提取参数变体(带端点归属)。
func extractTrafficVariants(method, rawURL string) []paramVariant {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	var out []paramVariant
	for name, vals := range q {
		if frontendNoiseKeys[strings.ToLower(name)] {
			continue
		}
		vs := vals
		if len(vs) > 4 {
			vs = vs[:4]
		}
		out = append(out, paramVariant{
			Name: name, Values: vs, Where: "traffic",
			Path: strings.ToUpper(method) + " " + normalizePath(u.Path),
		})
	}
	return out
}

// ---------- 3. 入库(幂等 upsert 到 assets) ----------

// recordReconSignals: 流量入库后同步提取并持久化三类信号。
// 全部走 assets 表(kind=gate|param-variant|entry), 复用既有 dedup/upsert 与
// claim 回喂通道 —— 不新增表, 不新增 API。
func (s *Server) recordReconSignals(ctx context.Context, taskID, method, rawURL string, status int, reqBody, respBody string) {
	if taskID == "" {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}

	// gate
	if g := extractGate(method, rawURL, status, respBody); g != nil {
		meta, _ := json.Marshal(map[string]any{"class": g.Class, "status": g.Status, "message": g.Message})
		s.upsertAsset(ctx, taskID, "gate", g.Endpoint, "gate:"+g.Endpoint+":"+g.Class, string(meta))
	}

	// ★ gate 解除(ADR-013c): 同端点后续出现 2xx ⇒ 前置已被爬过, 解除对应 gate。
	// 纯流量判定, 零 LLM 成本。背景: demo-notes 回归 173 条 gate 中 169 条是 401
	// "请先登录", worker 登录后这些 gate 仍永久标 blocked, 导致维度永远无法
	// 闭合、扩展轮烧到预算耗尽。解除后 blockedDimensions 不再计它们。
	if status >= 200 && status < 300 && !isStaticPath(u.Path) && !invalidCoveragePath(u.Path) {
		s.resolveGates(ctx, taskID, strings.ToUpper(method)+" "+normalizePath(u.Path))
	}

	// param-variant: 前端资源(JS/HTML)响应体 + 真实流量 query
	if status >= 200 && status < 300 {
		// 无 header 留痕，只放行实际前端资源，不把CSS/图片等static当API。
		if isFrontendResource(u.Path) {
			for _, pv := range extractFrontendVariants(respBody) {
				meta, _ := json.Marshal(map[string]any{
					"values": pv.Values, "where": pv.Where, "source": u.Path, "endpoints": pv.Endpoints,
				})
				s.upsertAssetMerge(ctx, taskID, "param-variant", pv.Name, "pv:"+pv.Name, string(meta))
			}
			// ★ 业务面(ADR-013b): 前端引用的 API 一级路由段 → 面配额信号。
			for _, sf := range extractFrontendSurfaces(respBody) {
				meta, _ := json.Marshal(map[string]any{"source": u.Path})
				s.upsertAsset(ctx, taskID, "surface", sf, "surface:"+sf, string(meta))
			}
			// ★ 第⑧项: 完整端点路径(含动作段) → 发现层确定性兜底。
			// LLM 建模漏模块时, 矩阵热更新用这份客观清单补面(见 backfillModelModules)。
			for _, ep := range extractFrontendEndpoints(respBody) {
				meta, _ := json.Marshal(map[string]any{"source": u.Path})
				s.upsertAsset(ctx, taskID, "frontend-endpoint", ep, "fep:"+ep, string(meta))
			}
		}
	}
	for _, pv := range extractTrafficVariants(method, rawURL) {
		meta, _ := json.Marshal(map[string]any{"values": pv.Values, "where": pv.Where, "endpoint": pv.Path})
		// 同名参数不同端点: dedup 键带端点, 保留归属
		s.upsertAsset(ctx, taskID, "param-variant", pv.Name+" @ "+pv.Path, "pv:"+pv.Name+":"+pv.Path, string(meta))
	}

	// entry: 2xx 的页面/路由(非 API、非静态资源) → 隐藏入口信号。
	// 典型: /admin /admin.html /manage /console —— 字典探测命中后自动入库。
	if status >= 200 && status < 300 && !isStaticPath(u.Path) && !strings.HasPrefix(u.Path, "/api/") && u.Path != "/" {
		s.upsertAsset(ctx, taskID, "entry", u.Path, "entry:"+u.Path, fmt.Sprintf(`{"status":%d}`, status))
	}
}

// resolveGates: 端点出现 2xx 时解除其全部门槛标记(meta.resolved=true)。
// 幂等: 已解除的不重复写。解除是"该端点已被成功触达"的流量事实 ——
// 不推断滥用是否成功, 只解除"进不去"这一层阻塞。
func (s *Server) resolveGates(ctx context.Context, taskID, endpoint string) {
	rows, err := s.pool.Query(ctx, `
		SELECT dedup_key, coalesce(meta,'') FROM assets
		WHERE task_id=$1 AND kind='gate' AND value=$2`, taskID, endpoint)
	if err != nil {
		return
	}
	type gk struct{ key, meta string }
	var pending []gk
	for rows.Next() {
		var k, m string
		if rows.Scan(&k, &m) == nil {
			var meta map[string]any
			if json.Unmarshal([]byte(m), &meta) == nil {
				if r, _ := meta["resolved"].(bool); r {
					continue // 已解除
				}
			}
			pending = append(pending, gk{k, m})
		}
	}
	rows.Close()
	for _, g := range pending {
		var meta map[string]any
		if json.Unmarshal([]byte(g.meta), &meta) != nil {
			meta = map[string]any{}
		}
		meta["resolved"] = true
		mb, _ := json.Marshal(meta)
		_, _ = s.pool.Exec(ctx, `
			UPDATE assets SET meta=$3 WHERE task_id=$1 AND dedup_key=$2`, taskID, g.key, string(mb))
	}
}

func (s *Server) upsertAsset(ctx context.Context, taskID, kind, value, dedup, meta string) {
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO assets(task_id, kind, value, dedup_key, meta)
		VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id, task_id, dedup_key) DO NOTHING`,
		taskID, kind, value, dedup, meta)
}

// upsertAssetMerge: 同 dedup 键已存在时合并 meta(JSON 浅合并, 数组并集去重)。
// 用于 param-variant: 同名变体可能出现在多个前端文件(app.js/admin.js),
// 各自的观测值与共现端点应累积而非被首个文件独占。
func (s *Server) upsertAssetMerge(ctx context.Context, taskID, kind, value, dedup, meta string) {
	var oldMeta string
	err := s.pool.QueryRow(ctx, `
		SELECT coalesce(meta,'') FROM assets WHERE task_id=$1 AND dedup_key=$2`, taskID, dedup).Scan(&oldMeta)
	if err != nil || oldMeta == "" {
		s.upsertAsset(ctx, taskID, kind, value, dedup, meta)
		return
	}
	var oldM, newM map[string]any
	if json.Unmarshal([]byte(oldMeta), &oldM) != nil || json.Unmarshal([]byte(meta), &newM) != nil {
		s.upsertAsset(ctx, taskID, kind, value, dedup, meta)
		return
	}
	for k, nv := range newM {
		ov, ok := oldM[k]
		if !ok {
			oldM[k] = nv
			continue
		}
		oa, aok := ov.([]any)
		na, nok := nv.([]any)
		if aok && nok {
			seen := map[string]bool{}
			var merged []any
			for _, item := range append(append([]any{}, oa...), na...) {
				key := fmt.Sprintf("%v", item)
				if !seen[key] {
					seen[key] = true
					merged = append(merged, item)
				}
			}
			if len(merged) > 8 {
				merged = merged[:8]
			}
			oldM[k] = merged
		} else {
			oldM[k] = nv // 标量: 新观测覆盖旧值
		}
	}
	mb, _ := json.Marshal(oldM)
	_, _ = s.pool.Exec(ctx, `
		UPDATE assets SET meta=$3 WHERE task_id=$1 AND dedup_key=$2`, taskID, dedup, string(mb))
}

// ---------- 4. 消费侧: planner situation 段落 ----------

// reconSituation: 把 gate/param-variant/entry 渲染成 planner 可操作的段落。
func (s *Server) reconSituation(ctx context.Context, taskID string) string {
	var sb strings.Builder

	// gates: 按类别聚合, 附通用爬升建议。
	// ★ ADR-013c: 只渲染未解除的 gate; 401 认证类与业务前置类分开 ——
	// 认证门靠登录解决(不是业务爬升), 且字典枚举会产生大量 401 洪峰,
	// 聚合显示避免淹没真正的业务门槛。
	type gateRow struct {
		endpoint, class, message string
		status                   int
	}
	var gates []gateRow
	if rows, err := s.pool.Query(ctx, `
		SELECT value, meta FROM assets WHERE task_id=$1 AND kind='gate' ORDER BY created_at LIMIT 400`, taskID); err == nil {
		for rows.Next() {
			var v, m string
			if rows.Scan(&v, &m) == nil {
				var meta struct {
					Class    string `json:"class"`
					Message  string `json:"message"`
					Status   int    `json:"status"`
					Resolved bool   `json:"resolved"`
				}
				_ = json.Unmarshal([]byte(m), &meta)
				if meta.Resolved {
					continue // 已被后续 2xx 解除
				}
				gates = append(gates, gateRow{v, meta.Class, meta.Message, meta.Status})
			}
		}
		rows.Close()
	}
	if len(gates) > 0 {
		var authGates, bizGates []gateRow
		for _, g := range gates {
			if g.status == 401 {
				authGates = append(authGates, g)
			} else {
				bizGates = append(bizGates, g)
			}
		}
		if len(authGates) > 0 {
			sb.WriteString(fmt.Sprintf("== AUTH GATES (%d endpoints returned 401 unauthenticated — this is an AUTH precondition, not a business gate: authenticate with known/leaked/registered credentials, then re-probe. Do NOT treat 401 as proof of safety) ==\n", len(authGates)))
			for i, g := range authGates {
				if i >= 8 {
					sb.WriteString(fmt.Sprintf("    … and %d more\n", len(authGates)-8))
					break
				}
				sb.WriteString("    - " + g.endpoint + "\n")
			}
		}
		if len(bizGates) > 0 {
			sb.WriteString("== ⚠ PRECONDITION GATES (attack surface BLOCKED by a business precondition — NOT verified safe; you MUST dispatch intents to satisfy the precondition through normal flows, then re-test) ==\n")
			sb.WriteString("  How to climb: the precondition is satisfied by SOME normal business flow the frontend already implements — read the fetched JS bundles for the flow that grants it (purchases/transactions that grant tier or points, lifecycle steps that advance state, the step that issues the ticket). Do NOT guess admin endpoints to force the state; drive the legitimate flow end-to-end, then retry the gated action.\n")
			byClass := map[string][]gateRow{}
			var classes []string
			for _, g := range bizGates {
				if _, ok := byClass[g.class]; !ok {
					classes = append(classes, g.class)
				}
				byClass[g.class] = append(byClass[g.class], g)
			}
			sort.Strings(classes)
			for _, c := range classes {
				hint := ""
				for _, gc := range gateClasses {
					if gc.Class == c {
						hint = gc.Hint
						break
					}
				}
				sb.WriteString(fmt.Sprintf("  [%s] %s\n", c, hint))
				for i, g := range byClass[c] {
					if i >= 10 {
						sb.WriteString(fmt.Sprintf("    … and %d more\n", len(byClass[c])-10))
						break
					}
					sb.WriteString(fmt.Sprintf("    - %s → %s\n", g.endpoint, truncateStr(g.message, 100)))
				}
			}
		}
	}

	// param-variants: 前端/流量观测到的上下文开关
	type pvRow struct{ name, meta string }
	var pvs []pvRow
	if rows, err := s.pool.Query(ctx, `
		SELECT value, meta FROM assets WHERE task_id=$1 AND kind='param-variant' ORDER BY created_at LIMIT 40`, taskID); err == nil {
		for rows.Next() {
			var v, m string
			if rows.Scan(&v, &m) == nil {
				pvs = append(pvs, pvRow{v, m})
			}
		}
		rows.Close()
	}
	if len(pvs) > 0 {
		sb.WriteString("== CONTEXT PARAMETER VARIANTS (observed in frontend code / real traffic — the SAME endpoint may take DIFFERENT validation branches per variant; test each variant explicitly, do NOT assume the default-path result covers them) ==\n")
		for _, p := range pvs {
			var meta struct {
				Values    []string `json:"values"`
				Endpoint  string   `json:"endpoint"`
				Source    string   `json:"source"`
				Endpoints []string `json:"endpoints"`
			}
			_ = json.Unmarshal([]byte(p.meta), &meta)
			loc := meta.Endpoint
			if loc == "" && len(meta.Endpoints) > 0 {
				loc = "co-occurs with " + strings.Join(meta.Endpoints, ", ") + " (frontend " + meta.Source + ")"
			}
			if loc == "" {
				loc = "frontend " + meta.Source
			}
			sb.WriteString(fmt.Sprintf("  - %s = {%s} @ %s\n", p.name, strings.Join(meta.Values, ","), loc))
		}
	}

	// ★ 业务面配额(ADR-013b): 前端引用但零流量的面 —— 硬缺口, 优先于关键词覆盖。
	if unexplored := s.unexploredSurfaces(ctx, taskID); len(unexplored) > 0 {
		sb.WriteString("== ⚠ UNEXPLORED BUSINESS SURFACES (referenced by the frontend but ZERO real traffic so far — an entire business domain is untested; dispatch at least one intent per surface BEFORE declaring done; keyword coverage does NOT count for these) ==\n")
		for _, sf := range unexplored {
			sb.WriteString("  - " + sf + "/*\n")
		}
	}

	// entries: 隐藏入口
	var entries []string
	if rows, err := s.pool.Query(ctx, `
		SELECT value FROM assets WHERE task_id=$1 AND kind='entry' ORDER BY created_at LIMIT 12`, taskID); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				entries = append(entries, v)
			}
		}
		rows.Close()
	}
	if len(entries) > 0 {
		sb.WriteString("== DISCOVERED ENTRIES (pages/routes reachable but possibly not linked from the main UI — fetch their HTML/JS and extract credentials/APIs; admin/staff surfaces often live here) ==\n")
		for _, e := range entries {
			sb.WriteString("  - " + e + "\n")
		}
	}
	return sb.String()
}

// blockedDims: 返回被 gate 阻塞的攻击面维度(用于覆盖三态判定)。
// 映射规则: gate 类别 → 它阻塞的维度。一个维度只要存在未解除的 gate,
// 就不能标 covered —— 必须单列 blocked, 推动 planner 补前置。
var gateBlocksDim = map[string][]string{
	"tier":        {"business-logic", "race-condition", "privilege-escalation"},
	"balance":     {"business-logic", "race-condition", "numeric-precision"},
	"stock":       {"race-condition", "business-logic"},
	"state":       {"state-machine", "payment-state", "business-logic"},
	"reservation": {"business-logic", "state-machine", "rate-limiting", "session-security"},
	"ticket":      {"payment-state", "write-tamper", "privilege-escalation"},
	"eligibility": {"business-logic", "privilege-escalation"},
	"throttle":    {"rate-limiting"},
}

// gateStillBlocking: gate meta 是否仍阻塞业务维度(纯函数, 可单测)。
// ★ ADR-013c: 已解除的 gate(同端点后续 2xx)不再阻塞; 401 认证门也不阻塞
// 业务维度 —— 它靠登录解决, 不是业务爬升。
func gateStillBlocking(metaJSON string) bool {
	var meta struct {
		Status   int  `json:"status"`
		Resolved bool `json:"resolved"`
	}
	_ = json.Unmarshal([]byte(metaJSON), &meta)
	return !meta.Resolved && meta.Status != 401
}

func (s *Server) blockedDimensions(ctx context.Context, taskID string) map[string]bool {
	blocked := map[string]bool{}
	if rows, err := s.pool.Query(ctx, `
		SELECT meta FROM assets WHERE task_id=$1 AND kind='gate'`, taskID); err == nil {
		for rows.Next() {
			var m string
			if rows.Scan(&m) == nil {
				if !gateStillBlocking(m) {
					continue
				}
				var meta struct {
					Class string `json:"class"`
				}
				_ = json.Unmarshal([]byte(m), &meta)
				for _, d := range gateBlocksDim[meta.Class] {
					blocked[d] = true
				}
			}
		}
		rows.Close()
	}
	return blocked
}
