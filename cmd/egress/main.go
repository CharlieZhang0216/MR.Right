// Mr.Right egress 强制代理: 沙箱唯一出网口 + 控制面中继。
//
// 职责:
//  1. 范围 ACL(fail-closed): 默认拒绝一切出网; 仅放行命中「运行中任务 scope」的 host。
//     scope 从 server /api/internal/scopes 拉取(30s 缓存), 厂商黑名单(.gov/.mil/.edu)最优先 deny。
//  2. DNS pinning: 域名先解析→IP 对 scope 校验→dial 已校验的 IP, 防 DNS rebinding。
//  3. 全量留痕: 每个 HTTP 请求/CONNECT 隧道/SOCKS5 连接上报 server(执行面不可篡改的 ground truth)。
//  4. SOCKS5(:1080): 给 nmap 等非 HTTP 工具用, 同一套 scope ACL 与留痕。
//  5. 控制面中继(:8792): runner 沙箱在 internal 网络无法直达宿主 host-gateway,
//     经此中继访问控制面 API。固定转发到 MRRIGHT_SERVER, 非开放代理。
//
// 设计立场: fail-closed —— server 不可达且无缓存时拒绝放行而非静默直通。
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charliezhang0216/mr.right/core/scope"
)

type config struct {
	listen       string
	socksListen  string
	relayListen  string
	server       string
	relayTarget  string // 控制面 host:port(中继固定目标)
	internalTok  string
	reportTok    string // Independent traffic credential; not a proxy password.
	cacheTTL     time.Duration
	maxBodyStore int
	// 前端资源(JS/HTML)留痕上限: 业务参数开关常位于 bundle 后半段,
	// 16KB 截断会让侦察信号提取失明(ADR-013 回归实测发现)。
	frontendBodyStore int
}

type rule struct {
	Name    string `json:"name"`
	Target  string `json:"target"`
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Action  string `json:"action"`
	Prio    int    `json:"priority"`
	Enabled bool   `json:"enabled"`
}

type scopeTask struct {
	TaskID string   `json:"task_id"`
	Scope  []string `json:"scope"`
	Noise  string   `json:"noise"` // Noise Governor 档位(relaxed/moderate/strict), 控制面下发
}

type Proxy struct {
	cfg config
	http.Client
	reportClient *http.Client // 直连上报 server(不走代理)

	mu        sync.RWMutex
	hostRules []rule
	rulesAt   time.Time

	scopeMu sync.RWMutex
	scopeAt time.Time

	scopeDNSMu sync.Mutex // scope 域名反向解析缓存(IP 请求 vs 域名 scope)
	scopeDNS   map[string]scopeDNSRow
	// ★ ADR-015: 每任务独立 scope 是放行决策的唯一依据(此前是并集放行 +
	// host 反查归属, 双任务并发互扩白名单)。数据面凭据携带 taskID,
	// 放行和留痕只使用验证过的任务身份；无身份留痕保持未归属。
	taskScopes []taskScope

	// Noise Governor: 任务级节流状态(档位经 internalScopes 下发)。
	noiseMu    sync.Mutex
	noiseGates map[string]*noiseGate
	// noiseOverride: 测试/运维覆写生效参数(生产恒 nil → 用档位参数)。
	noiseOverride map[string]noiseLimits
}

type taskScope struct {
	taskID  string
	entries []scope.Entry
	noise   string
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.listen, "listen", envOr("EGRESS_LISTEN", "127.0.0.1:8791"), "http proxy listen addr")
	flag.StringVar(&cfg.socksListen, "socks", envOr("EGRESS_SOCKS", "0.0.0.0:1080"), "socks5 listen addr")
	flag.StringVar(&cfg.relayListen, "relay", envOr("EGRESS_RELAY", "0.0.0.0:8792"), "control-plane relay listen addr")
	flag.StringVar(&cfg.server, "server", envOr("MRRIGHT_SERVER", "http://127.0.0.1:8790"), "control plane url")
	flag.StringVar(&cfg.internalTok, "token", os.Getenv("MRRIGHT_INTERNAL_TOKEN"), "runner/proxy token")
	flag.StringVar(&cfg.reportTok, "report-token", os.Getenv("MRRIGHT_EGRESS_TOKEN"), "independent traffic ingestion token")
	flag.StringVar(&cfg.relayTarget, "relay-target", envOr("MRRIGHT_RELAY_TARGET", "host.docker.internal:8790"), "relay upstream (control plane host:port)")
	cfg.cacheTTL = 30 * time.Second
	cfg.maxBodyStore = 16 << 10
	cfg.frontendBodyStore = 512 << 10
	flag.Parse()
	if cfg.internalTok == "" || len(cfg.reportTok) < 32 || cfg.reportTok == cfg.internalTok {
		log.Fatal("runner token and a distinct MRRIGHT_EGRESS_TOKEN (at least 32 characters) are required")
	}

	p := &Proxy{cfg: cfg}
	// egress 自身转发到目标必须直连(它自己就是代理, 绝不能再走 HTTP_PROXY 环境变量,
	// 否则 docker config.json 注入的宿主代理会让转发全部失败)。
	// DialContext 实施 DNS pinning: 解析→scope 校验→只 dial 已校验的 IP。
	p.Transport = &http.Transport{
		Proxy:                 nil, // ★ 直连, 不读环境代理
		DialContext:           p.pinnedDial,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          64,
	}
	// ★ 回归修复⑤(可复用, 非靶机特化): 正向代理必须透传目标的原始响应,
	// 绝不替沙箱内工具跟随重定向。Go http.Client 零值 CheckRedirect=nil 会
	// 自动跟随 3xx —— 登录成功返回 "302 + Set-Cookie: session_token=...; Secure"
	// 时, 代理跟到 Location 后把最终 200(landing)回给 worker, Set-Cookie 在
	// 跟随中丢失 → worker 永远拿不到会话, 误判"登录失败/无 session", 且 traffic
	// 只记最终 200、302 与 Cookie 全失明(acme-portal 回归实测: 靶机 sessions 表已有
	// 8 条成功会话, worker 视角却全程 no-session; 全库 23 万条流量零 3xx)。
	// 重定向语义交给 curl/python 等客户端自己处理, 代理只忠实转发第一跳。
	p.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	// 上报 server 的 client 同样直连(host.docker.internal 经 egress-net 不走代理)。
	p.reportClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}

	go p.runSOCKS()
	go p.runRelay()

	srv := &http.Server{Addr: cfg.listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("[egress] Mr.Right egress proxy: http=%s socks5=%s relay=%s (server=%s)",
		cfg.listen, cfg.socksListen, cfg.relayListen, cfg.server)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

// ---------- scope 白名单(缓存) ----------

func (p *Proxy) scopes() {
	p.scopeMu.RLock()
	fresh := time.Since(p.scopeAt) < p.cfg.cacheTTL
	p.scopeMu.RUnlock()
	if fresh {
		return
	}

	tasks, err := p.fetchScopes()
	p.scopeMu.Lock()
	if err != nil {
		// fail-closed: 拿不到 scope 时保留旧缓存(可能为空→全拒)
		log.Printf("[egress] scope fetch failed: %v (cache age %s)", err, time.Since(p.scopeAt))
	} else {
		p.scopeAt = time.Now()
		var perTask []taskScope
		for _, t := range tasks {
			perTask = append(perTask, taskScope{taskID: t.TaskID, entries: scope.Parse(t.Scope), noise: t.Noise})
		}
		p.taskScopes = perTask
	}
	p.scopeMu.Unlock()
}

func (p *Proxy) fetchScopes() ([]scopeTask, error) {
	req, _ := http.NewRequest("GET", p.cfg.server+"/api/internal/scopes", nil)
	req.Header.Set("X-Internal-Token", p.cfg.internalTok)
	resp, err := p.reportClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("scopes http %d", resp.StatusCode)
	}
	var out struct {
		Tasks []scopeTask `json:"tasks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}

// ---------- host 规则(厂商黑名单, 缓存) ----------

func (p *Proxy) rules() []rule {
	p.mu.RLock()
	if time.Since(p.rulesAt) < p.cfg.cacheTTL {
		rs := p.hostRules
		p.mu.RUnlock()
		return rs
	}
	p.mu.RUnlock()

	rs, err := p.fetchRules()
	p.mu.Lock()
	if err != nil {
		log.Printf("[egress] rules fetch failed: %v (cache age %s)", err, time.Since(p.rulesAt))
		rs = p.hostRules
	} else {
		p.rulesAt = time.Now()
		p.hostRules = rs
	}
	out := p.hostRules
	p.mu.Unlock()
	return out
}

func (p *Proxy) fetchRules() ([]rule, error) {
	req, _ := http.NewRequest("GET", p.cfg.server+"/api/internal/rules", nil)
	req.Header.Set("X-Internal-Token", p.cfg.internalTok)
	resp, err := p.reportClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("rules http %d", resp.StatusCode)
	}
	var all []rule
	if err := json.NewDecoder(resp.Body).Decode(&all); err != nil {
		return nil, err
	}
	var hosts []rule
	for _, r := range all {
		if r.Target == "host" && r.Enabled {
			hosts = append(hosts, r)
		}
	}
	return hosts, nil
}

// ---------- 任务身份(ADR-015: 按任务独立 scope, 消除并集互扩) ----------

// proxyCred: 数据面代理凭据。username = taskID(UUID), password = internal token。
// 注入形态: HTTP_PROXY=http://<taskID>:<token>@egress:8791(curl/wget/python-requests
// 自动转 Proxy-Authorization: Basic); SOCKS5 user/pass 认证(RFC1929);
// SOCKS4a USERID 携带 "taskID:token"(nmap/proxychains)。
// 身份即授权边界: 放行决策只查该任务自己的 scope, 并发任务互不扩权。
type proxyCred struct {
	taskID   string
	intentID string // 可选: user 形如 "taskID.intentID" 时携带, 仅用于留痕归属
	ok       bool   // 凭据合法且任务在运行中 scope 列表里
}

// verifyCred: 校验 taskID+token。token 比对用恒定时间语义(长度先比, 内容
// subtle 比对可后续加固; internal 网内威胁模型有限)。任务必须出现在
// 当前运行中 scope 列表 —— 停止/伪造的任务 ID 一律拒绝。
// ★ intent 后缀: user 可写 "taskID.intentID"(taskID 是 UUID 无点, 首个 '.'
// 分隔)。授权仍只按 taskID 查 scope —— intent 后缀不扩权, 仅供留痕归属;
// intent 真实性由控制面校验(属于该任务才接受)。
func (p *Proxy) verifyCred(taskID, token string) proxyCred {
	intentID := ""
	if i := strings.IndexByte(taskID, '.'); i > 0 {
		taskID, intentID = taskID[:i], taskID[i+1:]
	}
	if taskID == "" || token == "" || token != p.cfg.internalTok {
		return proxyCred{}
	}
	p.scopes() // 刷新缓存(30s TTL)
	p.scopeMu.RLock()
	defer p.scopeMu.RUnlock()
	for _, ts := range p.taskScopes {
		if ts.taskID == taskID {
			return proxyCred{taskID: taskID, intentID: intentID, ok: true}
		}
	}
	return proxyCred{}
}

// credFromBasic: 解析 Proxy-Authorization: Basic base64(user:pass)。
func credFromBasic(h string) (user, pass string, ok bool) {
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

// credFromRequest: HTTP/CONNECT 请求的任务身份。
func (p *Proxy) credFromRequest(r *http.Request) proxyCred {
	u, pw, ok := credFromBasic(r.Header.Get("Proxy-Authorization"))
	if !ok {
		return proxyCred{}
	}
	return p.verifyCred(u, pw)
}

// taskEntries: 取指定任务的 scope 条目(放行决策唯一依据)。
func (p *Proxy) taskEntries(taskID string) ([]scope.Entry, []string, bool) {
	p.scopeMu.RLock()
	defer p.scopeMu.RUnlock()
	for _, ts := range p.taskScopes {
		if ts.taskID == taskID {
			var raw []string
			for _, e := range ts.entries {
				raw = append(raw, e.Raw)
			}
			return ts.entries, raw, true
		}
	}
	return nil, nil, false
}

// ---------- 统一出网决策(fail-closed, 按任务) ----------

// resolveAndAuthorize: 解析 host → 黑名单/该任务 scope 校验。
// 返回已校验的 IP 列表(dial 时钉死用, 防 DNS rebinding)。
// 决策顺序: 任务身份(缺失/非法即拒) → 厂商黑名单 deny → 该任务 scope 白名单。
// ★ ADR-015: 不再用运行中任务并集 —— A 任务沙箱打 B 任务目标必须被拒。
func (p *Proxy) resolveAndAuthorize(hostport string, cred proxyCred) (ips []net.IP, denyReason string) {
	if !cred.ok {
		return nil, "missing or invalid proxy credentials (task identity required)"
	}
	host, _ := splitHostPort(hostport)

	// 1. 厂商黑名单/用户 host 规则: deny 最优先
	if reason := p.ruleDeny(host); reason != "" {
		return nil, reason
	}

	// 2. 解析 IP(IP 字面量直接过; 域名走 DNS)
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
		if err != nil {
			return nil, "dns resolution failed: " + err.Error()
		}
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil {
				ips = append(ips, v4) // 优先 IPv4(容器网络通常无 IPv6 出口)
			} else {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, "dns returned no addresses"
		}
	}

	// 3. 该任务自己的 scope(fail-closed 核心): 未命中即 deny, 不看别的任务。
	// 双形态匹配: 原始 hostport + 已解析 IP 形态 —— scope 写域名而工具
	// (proxychains/nmap)本地解析后以 IP 出网时, 域名条目须按其解析结果命中,
	// 与 MatchHost 的 resolved 语义一致(用户写域名即授权其当前解析结果)。
	entries, raw, found := p.taskEntries(cred.taskID)
	if !found || len(raw) == 0 {
		return nil, "out-of-scope (task not running or empty scope; egress fail-closed)"
	}
	if scope.MatchHost(entries, hostport, ips) {
		return ips, ""
	}
	_, port := splitHostPort(hostport)
	for _, ip := range ips {
		if scope.MatchHost(entries, net.JoinHostPort(ip.String(), port), ips) {
			return ips, ""
		}
	}
	// 反向形态: 请求是 IP 而 scope 是域名 —— 解析 scope 域名(带缓存),
	// 请求 IP 命中其解析结果即放行。egress 是系统唯一解析点, 这里解析
	// 不破坏"控制面不解析目标"的分工。
	if net.ParseIP(host) != nil {
		for _, e := range entries {
			if e.IsIP || e.IsCIDR || e.Host == "" {
				continue
			}
			if e.Port != "" && port != "" && e.Port != port {
				continue
			}
			for _, sip := range p.resolveScopeHost(e.Host) {
				if sip.String() == host {
					return ips, ""
				}
			}
		}
	}
	return nil, "out-of-scope (not in task scope: " + strings.Join(raw, ",") + ")"
}

// resolveScopeHost: scope 域名解析缓存(60s TTL)。只服务于"IP 请求 vs 域名
// scope"的反向匹配; 解析失败缓存空结果防抖(失败也记时间戳)。
func (p *Proxy) resolveScopeHost(host string) []net.IP {
	p.scopeDNSMu.Lock()
	defer p.scopeDNSMu.Unlock()
	if p.scopeDNS == nil {
		p.scopeDNS = map[string]scopeDNSRow{}
	}
	if row, ok := p.scopeDNS[host]; ok && time.Since(row.at) < 60*time.Second {
		return row.ips
	}
	var ips []net.IP
	if addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), host); err == nil {
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	p.scopeDNS[host] = scopeDNSRow{ips: ips, at: time.Now()}
	return ips
}

type scopeDNSRow struct {
	ips []net.IP
	at  time.Time
}

// attrTask: only authenticated proxy identity can attribute traffic. A denied
// unauthenticated request remains unattributed; a host match is not task identity.
func (p *Proxy) attrTask(cred proxyCred, _ string) string {
	if cred.ok {
		return cred.taskID
	}
	return ""
}

// attrIntent: intent 归属与 task 归属同口径 —— 只认已认证代理身份。
func (p *Proxy) attrIntent(cred proxyCred) string {
	if cred.ok {
		return cred.intentID
	}
	return ""
}

func (p *Proxy) ruleDeny(host string) string {
	host = strings.ToLower(host)
	for _, r := range p.rules() {
		// Enabled 双重检查: fetchRules 已过滤, 此处纵深防御(与 core/guard 语义一致)
		if !r.Enabled || r.Action != "deny" || !matchHostRule(r, host) {
			continue
		}
		return r.Name
	}
	return ""
}

// ctxCredKey: 请求身份随 context 传到 DialContext(pinnedDial 二次校验用)。
type ctxCredKey struct{}

// pinnedDial: HTTP 转发的 DialContext —— 解析→该任务 scope 校验→只连已校验 IP。
func (p *Proxy) pinnedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "80"
	}
	cred, _ := ctx.Value(ctxCredKey{}).(proxyCred)
	ips, deny := p.resolveAndAuthorize(net.JoinHostPort(host, port), cred)
	if deny != "" {
		return nil, fmt.Errorf("blocked by egress policy: %s", deny)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses")
	}
	return nil, lastErr
}

func matchHostRule(r rule, host string) bool {
	switch r.Type {
	case "fuzzy_domain":
		p := strings.ToLower(r.Pattern)
		return host == strings.TrimPrefix(p, ".") || strings.HasSuffix(host, p)
	case "regex":
		re, err := regexp.Compile(r.Pattern)
		return err == nil && re.MatchString(host)
	}
	return false
}

func splitHostPort(hostport string) (host, port string) {
	if strings.HasPrefix(hostport, "[") {
		if i := strings.Index(hostport, "]:"); i > 0 {
			return hostport[1:i], hostport[i+2:]
		}
		return strings.Trim(hostport, "[]"), ""
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	return hostport, ""
}

func hostOnly(hostport string) string {
	if i := strings.LastIndex(hostport, ":"); i > 0 && !strings.Contains(hostport[i:], "]") {
		return hostport[:i]
	}
	return hostport
}

// ---------- HTTP 正向代理 ----------

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "not a proxy request", http.StatusBadRequest)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	host := r.URL.Host
	cred := p.credFromRequest(r)

	// 预检: 任务身份 + 该任务 scope/黑名单(真正的 dial 还有一层 pinnedDial 钉死 IP)
	port := r.URL.Port()
	if port == "" {
		if r.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if _, deny := p.resolveAndAuthorize(net.JoinHostPort(hostOnly(host), port), cred); deny != "" {
		p.reportTraffic(r, cred, host, 0, true, deny, nil, nil, time.Since(start), 0)
		log.Printf("[egress] DENY %s %s (%s)", r.Method, r.URL, deny)
		if !cred.ok {
			w.Header().Set("Proxy-Authenticate", `Basic realm="mrright-egress"`)
			http.Error(w, "407 proxy credentials required: "+deny, http.StatusProxyAuthRequired)
			return
		}
		http.Error(w, "403 blocked by egress policy: "+deny, http.StatusForbidden)
		return
	}

	// Noise Governor: scope ACL 通过后、转发前准入(排队不丢请求)。
	// relaxed 直通零开销; 等待时长诚实入留痕。
	throttleWait := p.noiseWait(r.Context(), cred, 0)
	defer p.noiseDone(cred)

	// 复制请求(留 body); 身份随 context 传给 pinnedDial 做二次校验
	var reqBody []byte
	if r.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, 4<<20))
		r.Body.Close()
	}
	out := r.Clone(context.WithValue(r.Context(), ctxCredKey{}, cred))
	out.Body = io.NopCloser(bytes.NewReader(reqBody))
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization") // 凭据不外泄给目标

	resp, err := p.Client.Do(out)
	if err != nil {
		p.reportTraffic(r, cred, host, 0, false, "", reqBody, nil, time.Since(start), throttleWait)
		http.Error(w, "egress upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	p.noiseFeedback(cred, resp.StatusCode)
	p.reportTraffic(r, cred, host, resp.StatusCode, false, "", reqBody, respBody, time.Since(start), throttleWait)

	// 回写给沙箱内工具
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	w.Write(respBody)
}

// ---------- CONNECT(TLS 隧道: ACL + pin IP, 元数据留痕) ----------

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	cred := p.credFromRequest(r)
	ips, deny := p.resolveAndAuthorize(host, cred)
	if deny != "" {
		p.reportConnect(cred, host, true, deny, 0)
		log.Printf("[egress] DENY CONNECT %s (%s)", host, deny)
		if !cred.ok {
			w.Header().Set("Proxy-Authenticate", `Basic realm="mrright-egress"`)
			http.Error(w, "407 proxy credentials required: "+deny, http.StatusProxyAuthRequired)
			return
		}
		http.Error(w, "403 blocked by egress policy: "+deny, http.StatusForbidden)
		return
	}
	// Noise Governor: 隧道建立同样准入(排队不丢)。TLS 隧道内状态码不可见,
	// 退避回喂只对明文 HTTP 路径生效 —— 这是诚实的能力边界, 不伪造反馈。
	throttleWait := p.noiseWait(r.Context(), cred, 0)
	defer p.noiseDone(cred)
	// 钉死已校验 IP: 防客户端在 ACL 后二次解析到不同 IP(rebinding)
	_, port := splitHostPort(host)
	if port == "" {
		port = "443"
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var target net.Conn
	var err error
	for _, ip := range ips {
		if target, err = d.Dial("tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			break
		}
	}
	if target == nil {
		p.reportConnect(cred, host, false, "", throttleWait)
		http.Error(w, "connect failed: "+fmt.Sprint(err), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		target.Close()
		http.Error(w, "hijack unsupported", 500)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		target.Close()
		return
	}
	conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	p.reportConnect(cred, host, false, "", throttleWait)
	// ★ 明文 HTTP-over-CONNECT 嗅探留痕(回归修复): worker 用 python
	// http.client.set_tunnel 走 CONNECT 隧道发明文 HTTP 时, 旧实现只记
	// 隧道元数据(无路径/状态/响应体) → 真实业务请求全部不可佐证,
	// 覆盖统计与证据核验双失明(acme-portal r14 实测)。这里对隧道内明文
	// HTTP 逐请求解析留痕; TLS 首字节 0x16 无法解析, 维持元数据留痕。
	go p.sniffTunnel(conn, target, cred, host)
}

// sniffTunnel: 双向转发 CONNECT 隧道流量; 客户端→目标方向若为明文 HTTP,
// 逐请求解析 method/path/请求体与响应状态/响应体并上报(与直接代理同口径)。
// 非 HTTP(TLS 等)原样透传, 不影响隧道语义。
func (p *Proxy) sniffTunnel(client, target net.Conn, cred proxyCred, host string) {
	defer client.Close()
	defer target.Close()
	// 响应方向: 原样转发, 同时把字节喂给解析侧(经 channel 串行化, 避免竞争)
	respCh := make(chan []byte, 64)
	go func() {
		defer close(respCh)
		buf := make([]byte, 32*1024)
		for {
			n, err := target.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if _, werr := client.Write(chunk); werr != nil {
					return
				}
				respCh <- chunk
			}
			if err != nil {
				return
			}
		}
	}()
	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	// TLS handshake(0x16)或其他二进制: 无法解析, 纯透传
	if first[0] == 0x16 || !isHTTPMethodStart(first[0]) {
		go func() {
			for range respCh {
			}
		}()
		io.Copy(target, br)
		return
	}
	reqBuf := &bytes.Buffer{}
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqBody, _ := io.ReadAll(io.LimitReader(req.Body, int64(p.cfg.maxBodyStore)))
		req.Body.Close()
		start := time.Now()
		// Noise Governor: 隧道内每个明文 HTTP 请求同样准入(排队不丢),
		// 响应状态码回喂退避阶梯。等待时长诚实入留痕。
		throttleWait := p.noiseWait(context.Background(), cred, 0)
		// 重建请求发给目标(绝对 URI → origin-form)
		reqBuf.Reset()
		req.URL.Scheme = ""
		req.URL.Host = ""
		req.RequestURI = ""
		if err := req.Write(reqBuf); err != nil {
			p.noiseDone(cred)
			return
		}
		if _, err := target.Write(reqBuf.Bytes()); err != nil {
			p.noiseDone(cred)
			return
		}
		// 读响应(从 respCh 汇聚的字节流)
		respBytes := readTunnelResponse(respCh)
		code, respBody := parseRespHead(respBytes)
		p.noiseFeedback(cred, code)
		p.noiseDone(cred)
		path := req.URL.Path
		if req.URL.RawQuery != "" {
			path += "?" + req.URL.RawQuery
		}
		p.postReport(trafficReport{
			TaskID: p.attrTask(cred, host), IntentID: p.attrIntent(cred), Host: host,
			Method: req.Method, URL: "http://" + host + path, StatusCode: code,
			ReqBody: clip(reqBody, p.cfg.maxBodyStore), RespBody: clip(respBody, p.respBodyLimit(req.URL.Path)),
			DurationMs: time.Since(start).Milliseconds(), AuthContext: p.authContext(req),
			ThrottleWaitMs: throttleWait.Milliseconds(),
		})
	}
}

func isHTTPMethodStart(b byte) bool {
	// 常见方法首字母: G(GET) P(POST/PUT/PATCH) D(DELETE) H(HEAD) O(OPTIONS) T(TRACE) C(CONNECT)
	return b == 'G' || b == 'P' || b == 'D' || b == 'H' || b == 'O' || b == 'T' || b == 'C'
}

// readTunnelResponse: 从响应 channel 读出一个完整 HTTP 响应(头+体)。
// 简化实现: 读到头部结束 + Content-Length 体或连接关闭; 上限 256KB 防失控。
func readTunnelResponse(respCh chan []byte) []byte {
	var acc bytes.Buffer
	deadline := time.After(30 * time.Second)
	headerDone := false
	contentLen := -1
	chunked := false
	for acc.Len() < 256*1024 {
		select {
		case chunk, ok := <-respCh:
			if !ok {
				return acc.Bytes()
			}
			acc.Write(chunk)
			if !headerDone {
				if idx := bytes.Index(acc.Bytes(), []byte("\r\n\r\n")); idx >= 0 {
					headerDone = true
					head := string(acc.Bytes()[:idx])
					for _, line := range strings.Split(head, "\r\n") {
						lower := strings.ToLower(line)
						if strings.HasPrefix(lower, "content-length:") {
							contentLen, _ = strconv.Atoi(strings.TrimSpace(line[len("content-length:"):]))
						}
						if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
							chunked = true
						}
					}
					if contentLen >= 0 && acc.Len() >= idx+4+contentLen {
						return acc.Bytes()
					}
					if chunked && bytes.Contains(acc.Bytes(), []byte("0\r\n\r\n")) {
						return acc.Bytes()
					}
					if contentLen < 0 && !chunked {
						return acc.Bytes() // 无长度声明: 头部即止(如 204/304)
					}
				}
			} else {
				idx := bytes.Index(acc.Bytes(), []byte("\r\n\r\n"))
				if contentLen >= 0 && acc.Len() >= idx+4+contentLen {
					return acc.Bytes()
				}
				if chunked && bytes.Contains(acc.Bytes(), []byte("0\r\n\r\n")) {
					return acc.Bytes()
				}
			}
		case <-deadline:
			return acc.Bytes()
		}
	}
	return acc.Bytes()
}

func parseRespHead(b []byte) (int, []byte) {
	idx := bytes.Index(b, []byte("\r\n\r\n"))
	if idx < 0 {
		return 0, b
	}
	head := string(b[:idx])
	code := 0
	if i := strings.Index(head, " "); i > 0 && len(head) > i+4 {
		code, _ = strconv.Atoi(head[i+1 : i+4])
	}
	return code, b[idx+4:]
}

// ---------- SOCKS5(nmap 等非 HTTP 工具, 同一套 ACL 与留痕) ----------

func (p *Proxy) runSOCKS() {
	ln, err := net.Listen("tcp", p.cfg.socksListen)
	if err != nil {
		log.Printf("[egress] socks5 listen failed: %v", err)
		return
	}
	log.Printf("[egress] socks5 listening on %s", p.cfg.socksListen)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleSOCKS(c)
	}
}

// handleSOCKS: 按首字节分流 SOCKS5(0x05) / SOCKS4·4a(0x04)。
// 两种协议共用同一套 scope ACL(resolveAndAuthorize)与 pinned dial。
// SOCKS4a 支持远程域名解析(ATYP 0.0.0.x + 域名字符串)—— nmap 7.95 仅支持
// socks4/http 协议, 沙箱在 internal 网无法本地解析域名, SOCKS4a 是 nmap 打
// 域名目标的唯一可行路径。
func (p *Proxy) handleSOCKS(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		return
	}
	switch first[0] {
	case 5:
		p.handleSOCKS5(c, first)
	case 4:
		p.handleSOCKS4(c, first)
	}
}

func (p *Proxy) handleSOCKS5(c net.Conn, first []byte) {
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	n := int(buf[0])
	if n <= 0 || n > 16 {
		return
	}
	methods := make([]byte, n)
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// ★ ADR-015: 只接受 user/pass 认证(0x02, RFC1929) —— username=taskID,
	// password=internal token。no-auth 一律拒绝(身份即授权边界)。
	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
		}
	}
	if !hasUserPass {
		c.Write([]byte{5, 0xFF}) // 无可接受认证方式
		return
	}
	c.Write([]byte{5, 0x02})
	cred := p.socks5Auth(c)
	if !cred.ok {
		return // socks5Auth 已回写认证失败
	}
	// 请求: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // command not supported
		return
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3: // 域名
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		d := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	case 4: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}) // address type not supported
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(pb)))
	p.proxySOCKS(c, cred, host, port, "SOCKS5")
}

// socks5Auth: RFC1929 user/pass 子协商。VER(0x01) ULEN USER PLEN PASS。
// 成功回写 {0x01, 0x00}, 失败 {0x01, 0x01} 并返回零值 cred。
func (p *Proxy) socks5Auth(c net.Conn) proxyCred {
	hdr := make([]byte, 2) // VER ULEN
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x01 {
		return proxyCred{}
	}
	user := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return proxyCred{}
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(c, pl); err != nil {
		return proxyCred{}
	}
	pass := make([]byte, int(pl[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return proxyCred{}
	}
	cred := p.verifyCred(string(user), string(pass))
	if !cred.ok {
		c.Write([]byte{0x01, 0x01}) // auth failure
		log.Printf("[egress] DENY socks5 auth (task=%q)", string(user))
		return proxyCred{}
	}
	c.Write([]byte{0x01, 0x00}) // auth success
	return cred
}

// handleSOCKS4: VER(=4) CMD(1=CONNECT) PORT(2) IP(4) USERID(NUL) [DOMAIN(NUL)]
// SOCKS4a: IP=0.0.0.x(x≠0) 时, USERID 后跟 NUL 结尾的域名, 由代理侧解析。
func (p *Proxy) handleSOCKS4(c net.Conn, first []byte) {
	hdr := make([]byte, 7) // CMD PORT(2) IP(4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if hdr[0] != 1 { // 仅支持 CONNECT
		c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) // rejected
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(hdr[1:3])))
	ipBytes := hdr[3:7]
	// ★ ADR-015: USERID 携带 "taskID:token"(SOCKS4 无独立认证字段,
	// nmap --proxy socks4://user:pass@host:port 不支持, 由 proxychains
	// conf 的 socks4 行不支持认证 —— 实际通道是 runner 生成的 socks5 配置;
	// SOCKS4 保留 USERID 身份是为手工 curl --socks4a 场景)。
	userid, err := readUntilNUL(c, 512)
	if err != nil {
		return
	}
	cred := proxyCred{}
	if i := strings.IndexByte(userid, ':'); i > 0 {
		cred = p.verifyCred(userid[:i], userid[i+1:])
	}
	is4a := ipBytes[0] == 0 && ipBytes[1] == 0 && ipBytes[2] == 0 && ipBytes[3] != 0
	host := ""
	if is4a {
		d, err := readUntilNUL(c, 512)
		if err != nil || d == "" {
			c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0})
			return
		}
		host = d
	} else {
		host = net.IP(ipBytes).String()
	}
	p.proxySOCKS(c, cred, host, port, "SOCKS4")
}

// proxySOCKS: SOCKS4/5 共用 —— 任务身份 + scope ACL → pinned dial → 握手 → 中继。
func (p *Proxy) proxySOCKS(c net.Conn, cred proxyCred, host, port, proto string) {
	target := net.JoinHostPort(host, port)
	ips, deny := p.resolveAndAuthorize(target, cred)
	if deny != "" {
		log.Printf("[egress] DENY %s %s (%s)", strings.ToLower(proto), target, deny)
		// ★ 先回写拒绝响应再上报留痕: 留痕是尽力而为, 不能让上报延迟/失败
		//   阻塞或吞掉对客户端的应答。
		if proto == "SOCKS5" {
			c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // not allowed by ruleset
		} else {
			c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) // rejected/failed
		}
		p.postReport(trafficReport{TaskID: p.attrTask(cred, target), IntentID: p.attrIntent(cred), Host: target, Method: proto, URL: "tcp://" + target, Denied: true, DenyReason: deny})
		return
	}
	// Noise Governor: 连接级准入(排队不丢)。SOCKS 载荷不透明, 无状态码
	// 回喂 —— 退避只对可见状态码的 HTTP 路径生效, 不伪造反馈。
	throttleWait := p.noiseWait(context.Background(), cred, 0)
	defer p.noiseDone(cred)
	d := &net.Dialer{Timeout: 10 * time.Second}
	var up net.Conn
	var err error
	for _, ip := range ips {
		if up, err = d.Dial("tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			break
		}
	}
	if up == nil {
		if proto == "SOCKS5" {
			c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // general failure
		} else {
			c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0})
		}
		p.postReport(trafficReport{TaskID: p.attrTask(cred, target), IntentID: p.attrIntent(cred), Host: target, Method: proto, URL: "tcp://" + target, ThrottleWaitMs: throttleWait.Milliseconds()})
		return
	}
	if proto == "SOCKS5" {
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) // succeeded
	} else {
		c.Write([]byte{0, 0x5A, 0, 0, 0, 0, 0, 0}) // granted
	}
	p.postReport(trafficReport{TaskID: p.attrTask(cred, target), IntentID: p.attrIntent(cred), Host: target, Method: proto, URL: "tcp://" + target, ThrottleWaitMs: throttleWait.Milliseconds()})
	c.SetDeadline(time.Time{})
	// 阻塞双向拷贝: 返回即 defer 关闭连接, 不能只起 goroutine 就走
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(up, c) }()
	go io.Copy(c, up)
	<-done
	up.Close()
}

// readUntilNUL: 读最多 limit 字节直到 NUL, 返回 NUL 前的内容。
func readUntilNUL(c net.Conn, limit int) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for i := 0; i < limit; i++ {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		if one[0] == 0 {
			return string(b), nil
		}
		b = append(b, one[0])
	}
	return string(b), nil
}

// ---------- 控制面 TCP 中继(runner 在 internal 网访问 server 的唯一通路) ----------

func (p *Proxy) runRelay() {
	ln, err := net.Listen("tcp", p.cfg.relayListen)
	if err != nil {
		log.Printf("[egress] relay listen failed: %v", err)
		return
	}
	log.Printf("[egress] control-plane relay listening on %s -> %s", p.cfg.relayListen, p.cfg.relayTarget)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			up, err := net.DialTimeout("tcp", p.cfg.relayTarget, 10*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			go io.Copy(up, c)
			io.Copy(c, up)
		}()
	}
}

// ---------- 留痕上报 ----------

type trafficReport struct {
	TaskID      string `json:"task_id"`
	IntentID    string `json:"intent_id,omitempty"` // 已认证代理身份携带的 intent(留痕归属)
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	Denied      bool   `json:"denied"`
	DenyReason  string `json:"deny_reason"`
	ReqBody     string `json:"req_body"`
	RespBody    string `json:"resp_body"`
	DurationMs  int64  `json:"duration_ms"`
	AuthContext string `json:"auth_context"`
	// ThrottleWaitMs: Noise Governor 排队等待时长(平台约束, 诚实标注)。
	// 0 = 未节流; >0 = 排队后真实转发, 不是 denied 也不是目标响应的一部分。
	ThrottleWaitMs int64 `json:"throttle_wait_ms,omitempty"`
}

// authContext fingerprints only target authentication headers, never proxy
// credentials. It proves an observed context variation, not a user's identity.
// Opaque TLS/SOCKS records have no request headers and retain an unknown value.
func (p *Proxy) authContext(r *http.Request) string {
	if r == nil || len(p.cfg.reportTok) < 32 {
		return ""
	}
	auth, cookies := r.Header.Values("Authorization"), r.Header.Values("Cookie")
	if len(auth) == 0 && len(cookies) == 0 {
		return "anonymous"
	}
	mac := hmac.New(sha256.New, []byte(p.cfg.reportTok))
	for _, field := range [][]string{auth, cookies} {
		for _, value := range field {
			fmt.Fprintf(mac, "%d:%s;", len(value), value)
		}
		mac.Write([]byte{0})
	}
	return fmt.Sprintf("hmac-sha256:%x", mac.Sum(nil))
}

func (p *Proxy) reportTraffic(r *http.Request, cred proxyCred, host string, code int, denied bool, ruleName string, reqBody, respBody []byte, dur time.Duration, throttleWait time.Duration) {
	rep := trafficReport{
		TaskID: p.attrTask(cred, host), IntentID: p.attrIntent(cred),
		Host:   host, Method: r.Method, URL: r.URL.String(), StatusCode: code,
		Denied: denied, DenyReason: ruleName,
		ReqBody: clip(reqBody, p.cfg.maxBodyStore), RespBody: clip(respBody, p.respBodyLimit(r.URL.Path)),
		DurationMs: dur.Milliseconds(), AuthContext: p.authContext(r),
		ThrottleWaitMs: throttleWait.Milliseconds(),
	}
	p.postReport(rep)
}

// respBodyLimit: 前端资源(JS/HTML/根页面)用更大留痕上限 —— 业务参数开关
// (query 字面量/对象键值)常位于 bundle 后半段, 通用 16KB 截断会让
// ADR-013 侦察信号提取失明。其余响应维持通用上限控制存储。
func (p *Proxy) respBodyLimit(path string) int {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".html") || lower == "/" || lower == "/index.html" {
		if p.cfg.frontendBodyStore > p.cfg.maxBodyStore {
			return p.cfg.frontendBodyStore
		}
	}
	return p.cfg.maxBodyStore
}

func (p *Proxy) reportConnect(cred proxyCred, host string, denied bool, ruleName string, throttleWait time.Duration) {
	p.postReport(trafficReport{TaskID: p.attrTask(cred, host), IntentID: p.attrIntent(cred), Host: host, Method: "CONNECT", URL: "https://" + host, Denied: denied, DenyReason: ruleName, ThrottleWaitMs: throttleWait.Milliseconds()})
}

func (p *Proxy) postReport(rep trafficReport) error {
	if p.reportClient == nil || len(p.cfg.reportTok) < 32 || p.cfg.reportTok == p.cfg.internalTok {
		return fmt.Errorf("independent traffic reporting is not configured")
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", p.cfg.server+"/api/internal/traffic", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Token", p.cfg.reportTok)
	resp, err := p.reportClient.Do(req)
	if err != nil {
		log.Printf("[egress] report failed: %v", err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("traffic ingestion http %d", resp.StatusCode)
		log.Printf("[egress] report failed: %v", err)
		return err
	}
	return nil
}

func clip(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "…[truncated]"
	}
	return string(b)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
