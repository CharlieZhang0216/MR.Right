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
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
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
}

type Proxy struct {
	cfg config
	http.Client
	reportClient *http.Client // 直连上报 server(不走代理)

	mu        sync.RWMutex
	hostRules []rule
	rulesAt   time.Time

	scopeMu   sync.RWMutex
	entries   []scope.Entry // 全部运行中任务 scope 的并集
	rawScopes []string      // 原始条目(留痕 deny 原因用)
	scopeAt   time.Time
	// ★ 多任务流量归属(ADR-012 修复): 每任务独立 scope 条目, 上报时按
	// 目标 host 反查授权任务。此前 egress 不带 task_id, server 兜底取
	// "最新 running 任务"——双任务并发时 A 的流量全部错记到 B 名下,
	// A 的佐证/反证闸门因查不到流量而失效(2026-11-18 双靶机实测暴露)。
	taskScopes []taskScope
}

type taskScope struct {
	taskID  string
	entries []scope.Entry
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.listen, "listen", envOr("EGRESS_LISTEN", "127.0.0.1:8791"), "http proxy listen addr")
	flag.StringVar(&cfg.socksListen, "socks", envOr("EGRESS_SOCKS", "0.0.0.0:1080"), "socks5 listen addr")
	flag.StringVar(&cfg.relayListen, "relay", envOr("EGRESS_RELAY", "0.0.0.0:8792"), "control-plane relay listen addr")
	flag.StringVar(&cfg.server, "server", envOr("MRRIGHT_SERVER", "http://127.0.0.1:8790"), "control plane url")
	flag.StringVar(&cfg.internalTok, "token", os.Getenv("MRRIGHT_INTERNAL_TOKEN"), "internal api token")
	flag.StringVar(&cfg.relayTarget, "relay-target", envOr("MRRIGHT_RELAY_TARGET", "host.docker.internal:8790"), "relay upstream (control plane host:port)")
	cfg.cacheTTL = 30 * time.Second
	cfg.maxBodyStore = 16 << 10
	cfg.frontendBodyStore = 512 << 10
	flag.Parse()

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

func (p *Proxy) scopes() ([]scope.Entry, []string) {
	p.scopeMu.RLock()
	if time.Since(p.scopeAt) < p.cfg.cacheTTL {
		e, raw := p.entries, p.rawScopes
		p.scopeMu.RUnlock()
		return e, raw
	}
	p.scopeMu.RUnlock()

	tasks, err := p.fetchScopes()
	p.scopeMu.Lock()
	if err != nil {
		// fail-closed: 拿不到 scope 时保留旧缓存(可能为空→全拒)
		log.Printf("[egress] scope fetch failed: %v (cache age %s)", err, time.Since(p.scopeAt))
	} else {
		p.scopeAt = time.Now()
		var raw []string
		var perTask []taskScope
		for _, t := range tasks {
			raw = append(raw, t.Scope...)
			perTask = append(perTask, taskScope{taskID: t.TaskID, entries: scope.Parse(t.Scope)})
		}
		p.rawScopes = raw
		p.entries = scope.Parse(raw)
		p.taskScopes = perTask
	}
	out, raw := p.entries, p.rawScopes
	p.scopeMu.Unlock()
	return out, raw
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

// ---------- 统一出网决策(fail-closed) ----------

// resolveAndAuthorize: 解析 host → scope/黑名单校验。
// 返回已校验的 IP 列表(dial 时钉死用, 防 DNS rebinding)。
// 决策顺序: 厂商黑名单 deny(最优先) → scope 白名单(未命中即 deny)。
func (p *Proxy) resolveAndAuthorize(hostport string) (ips []net.IP, denyReason string) {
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

	// 3. scope 白名单(fail-closed 核心): 域名条目按字面/子域匹配, IP/CIDR 按解析结果匹配
	entries, raw := p.scopes()
	if len(raw) == 0 {
		return nil, "out-of-scope (no running task scope; egress fail-closed)"
	}
	if !scope.MatchHost(entries, hostport, ips) {
		return nil, "out-of-scope (not in authorized scope: " + strings.Join(raw, ",") + ")"
	}
	return ips, ""
}

// taskForHost: 按目标 host:port 反查授权它的运行中任务(流量归属)。
// 多个任务 scope 重叠时取第一个匹配(确定性: scopes API 返回序); 无匹配返回 ""。
// 调用前须已通过 resolveAndAuthorize(并集放行), 这里只做归属不做放行决策。
func (p *Proxy) taskForHost(hostport string) string {
	host, _ := splitHostPort(hostport)
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		if addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), host); err == nil {
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
		}
	}
	p.scopeMu.RLock()
	defer p.scopeMu.RUnlock()
	for _, ts := range p.taskScopes {
		if scope.MatchHost(ts.entries, hostport, ips) {
			return ts.taskID
		}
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

// pinnedDial: HTTP 转发的 DialContext —— 解析→校验→只连已校验 IP(DNS pinning)。
func (p *Proxy) pinnedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "80"
	}
	ips, deny := p.resolveAndAuthorize(net.JoinHostPort(host, port))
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
		return strings.Contains(host, strings.ToLower(r.Pattern))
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

	// 预检: scope/黑名单(真正的 dial 还有一层 pinnedDial 钉死 IP)
	port := r.URL.Port()
	if port == "" {
		if r.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if _, deny := p.resolveAndAuthorize(net.JoinHostPort(hostOnly(host), port)); deny != "" {
		p.reportTraffic(r, host, 0, true, deny, nil, nil, time.Since(start))
		log.Printf("[egress] DENY %s %s (%s)", r.Method, r.URL, deny)
		http.Error(w, "403 blocked by egress policy: "+deny, http.StatusForbidden)
		return
	}

	// 复制请求(留 body)
	var reqBody []byte
	if r.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, 4<<20))
		r.Body.Close()
	}
	out := r.Clone(r.Context())
	out.Body = io.NopCloser(bytes.NewReader(reqBody))
	out.RequestURI = ""

	resp, err := p.Client.Do(out)
	if err != nil {
		p.reportTraffic(r, host, 0, false, "", reqBody, nil, time.Since(start))
		http.Error(w, "egress upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	p.reportTraffic(r, host, resp.StatusCode, false, "", reqBody, respBody, time.Since(start))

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
	ips, deny := p.resolveAndAuthorize(host)
	if deny != "" {
		p.reportConnect(host, true, deny)
		log.Printf("[egress] DENY CONNECT %s (%s)", host, deny)
		http.Error(w, "403 blocked by egress policy: "+deny, http.StatusForbidden)
		return
	}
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
		p.reportConnect(host, false, "")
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
	p.reportConnect(host, false, "")
	go func() { defer conn.Close(); defer target.Close(); io.Copy(target, conn) }()
	go func() { defer conn.Close(); defer target.Close(); io.Copy(conn, target) }()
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
	noAuth := false
	for _, m := range methods {
		if m == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		c.Write([]byte{5, 0xFF}) // 无可接受认证方式
		return
	}
	c.Write([]byte{5, 0})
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
	p.proxySOCKS(c, host, port, "SOCKS5")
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
	// 读 NUL 结尾的 USERID
	if _, err := readUntilNUL(c, 512); err != nil {
		return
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
	p.proxySOCKS(c, host, port, "SOCKS4")
}

// proxySOCKS: SOCKS4/5 共用 —— scope ACL → pinned dial → 成功握手 → 双向中继。
func (p *Proxy) proxySOCKS(c net.Conn, host, port, proto string) {
	target := net.JoinHostPort(host, port)
	ips, deny := p.resolveAndAuthorize(target)
	if deny != "" {
		log.Printf("[egress] DENY %s %s (%s)", strings.ToLower(proto), target, deny)
		// ★ 先回写拒绝响应再上报留痕: 留痕是尽力而为, 不能让上报延迟/失败
		//   阻塞或吞掉对客户端的应答。
		if proto == "SOCKS5" {
			c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // not allowed by ruleset
		} else {
			c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) // rejected/failed
		}
		p.postReport(trafficReport{TaskID: p.taskForHost(target), Host: target, Method: proto, URL: "tcp://" + target, Denied: true, DenyReason: deny})
		return
	}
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
		p.postReport(trafficReport{TaskID: p.taskForHost(target), Host: target, Method: proto, URL: "tcp://" + target})
		return
	}
	if proto == "SOCKS5" {
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) // succeeded
	} else {
		c.Write([]byte{0, 0x5A, 0, 0, 0, 0, 0, 0}) // granted
	}
	p.postReport(trafficReport{TaskID: p.taskForHost(target), Host: target, Method: proto, URL: "tcp://" + target})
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
	TaskID     string `json:"task_id"`
	Host       string `json:"host"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Denied     bool   `json:"denied"`
	DenyReason string `json:"deny_reason"`
	ReqBody    string `json:"req_body"`
	RespBody   string `json:"resp_body"`
	DurationMs int64  `json:"duration_ms"`
}

func (p *Proxy) reportTraffic(r *http.Request, host string, code int, denied bool, ruleName string, reqBody, respBody []byte, dur time.Duration) {
	rep := trafficReport{
		TaskID: p.taskForHost(host),
		Host:   host, Method: r.Method, URL: r.URL.String(), StatusCode: code,
		Denied: denied, DenyReason: ruleName,
		ReqBody: clip(reqBody, p.cfg.maxBodyStore), RespBody: clip(respBody, p.respBodyLimit(r.URL.Path)),
		DurationMs: dur.Milliseconds(),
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

func (p *Proxy) reportConnect(host string, denied bool, ruleName string) {
	p.postReport(trafficReport{TaskID: p.taskForHost(host), Host: host, Method: "CONNECT", URL: "https://" + host, Denied: denied, DenyReason: ruleName})
}

func (p *Proxy) postReport(rep trafficReport) {
	if p.reportClient == nil {
		return // 防御: 未初始化上报 client 时静默跳过, 绝不因留痕失败而崩溃主流程
	}
	body, _ := json.Marshal(rep)
	req, _ := http.NewRequest("POST", p.cfg.server+"/api/internal/traffic", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Token", p.cfg.internalTok)
	resp, err := p.reportClient.Do(req)
	if err != nil {
		log.Printf("[egress] report failed: %v", err)
		return
	}
	resp.Body.Close()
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
