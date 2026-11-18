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
var (
	dynamicHex = regexp.MustCompile(`^[0-9a-f]{8,}$`)
	dynamicNum = regexp.MustCompile(`^[0-9]+$`)
	hasDigit   = regexp.MustCompile(`[0-9]`)
)

func normalizePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if s == "" {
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
	// 静态资源不产生 gate
	if isStaticPath(u.Path) {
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
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".ico", ".woff", ".woff2", ".map", ".html"} {
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return true
		}
	}
	return p == "/" || p == ""
}

// ---------- 2. 上下文参数变体提取 ----------

// paramVariant: 观测到的上下文开关(参数名 → 值集合 + 出现位置)。
type paramVariant struct {
	Name   string
	Values []string
	Where  string // "frontend" | "traffic"
	Path   string // 关联端点(traffic 来源时)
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
func extractFrontendVariants(body string) []paramVariant {
	if len(body) < 32 {
		return nil
	}
	seen := map[string]map[string]bool{} // name -> values
	add := func(name, val string) {
		if frontendNoiseKeys[strings.ToLower(name)] || len(val) == 0 {
			return
		}
		// 纯数字值多为分页/页码, 但保留小整数(可能是开关 0/1)
		if seen[name] == nil {
			seen[name] = map[string]bool{}
		}
		seen[name][val] = true
	}
	for _, m := range reQueryLiteral.FindAllStringSubmatch(body, 200) {
		add(m[1], m[2])
	}
	for _, m := range reObjectKV.FindAllStringSubmatch(body, 400) {
		add(m[1], m[2])
	}
	for _, m := range reSearchParams.FindAllStringSubmatch(body, 100) {
		add(m[1], m[2])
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
		out = append(out, paramVariant{Name: name, Values: vs, Where: "frontend"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > 24 {
		out = out[:24]
	}
	return out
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

	// param-variant: 前端资源(JS/HTML)响应体 + 真实流量 query
	if status >= 200 && status < 300 {
		ct := "" // 无 header 留痕, 用路径后缀判定前端资源
		lower := strings.ToLower(u.Path)
		if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".html") || lower == "/" {
			ct = "frontend"
		}
		if ct == "frontend" {
			for _, pv := range extractFrontendVariants(respBody) {
				meta, _ := json.Marshal(map[string]any{"values": pv.Values, "where": pv.Where, "source": u.Path})
				s.upsertAsset(ctx, taskID, "param-variant", pv.Name, "pv:"+pv.Name, string(meta))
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

func (s *Server) upsertAsset(ctx context.Context, taskID, kind, value, dedup, meta string) {
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO assets(task_id, kind, value, dedup_key, meta)
		VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id, task_id, dedup_key) DO NOTHING`,
		taskID, kind, value, dedup, meta)
}

// ---------- 4. 消费侧: planner situation 段落 ----------

// reconSituation: 把 gate/param-variant/entry 渲染成 planner 可操作的段落。
func (s *Server) reconSituation(ctx context.Context, taskID string) string {
	var sb strings.Builder

	// gates: 按类别聚合, 附通用爬升建议
	type gateRow struct{ endpoint, class, message string }
	var gates []gateRow
	if rows, err := s.pool.Query(ctx, `
		SELECT value, meta FROM assets WHERE task_id=$1 AND kind='gate' ORDER BY created_at LIMIT 40`, taskID); err == nil {
		for rows.Next() {
			var v, m string
			if rows.Scan(&v, &m) == nil {
				var meta struct {
					Class   string `json:"class"`
					Message string `json:"message"`
				}
				_ = json.Unmarshal([]byte(m), &meta)
				gates = append(gates, gateRow{v, meta.Class, meta.Message})
			}
		}
		rows.Close()
	}
	if len(gates) > 0 {
		sb.WriteString("== ⚠ PRECONDITION GATES (attack surface BLOCKED by a business precondition — NOT verified safe; you MUST dispatch intents to satisfy the precondition through normal flows, then re-test) ==\n")
		byClass := map[string][]gateRow{}
		var classes []string
		for _, g := range gates {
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
			for _, g := range byClass[c] {
				sb.WriteString(fmt.Sprintf("    - %s → %s\n", g.endpoint, truncateStr(g.message, 100)))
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
				Values   []string `json:"values"`
				Endpoint string   `json:"endpoint"`
				Source   string   `json:"source"`
			}
			_ = json.Unmarshal([]byte(p.meta), &meta)
			loc := meta.Endpoint
			if loc == "" {
				loc = "frontend " + meta.Source
			}
			sb.WriteString(fmt.Sprintf("  - %s = {%s} @ %s\n", p.name, strings.Join(meta.Values, ","), loc))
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

func (s *Server) blockedDimensions(ctx context.Context, taskID string) map[string]bool {
	blocked := map[string]bool{}
	if rows, err := s.pool.Query(ctx, `
		SELECT meta FROM assets WHERE task_id=$1 AND kind='gate'`, taskID); err == nil {
		for rows.Next() {
			var m string
			if rows.Scan(&m) == nil {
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