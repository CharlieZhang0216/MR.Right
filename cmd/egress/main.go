// Mr.Right egress 强制代理: 沙箱唯一出网口。
// 职责: ① 范围 ACL(host 规则来自 server, 30s 刷新缓存) ② 全量留痕(请求/响应上报 server)
// Phase 0: HTTP 代理 + CONNECT 直通(仅 TCP 隧道留痕元数据, MITM TLS 解密 Phase 2 补)。
// 设计立场: fail-closed —— server 不可达时拒绝放行而非静默直通。
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type config struct {
	listen       string
	server       string
	internalTok  string
	cacheTTL     time.Duration
	maxBodyStore int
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

type Proxy struct {
	cfg config
	http.Client
	reportClient *http.Client // 直连上报 server(不走代理)

	mu        sync.RWMutex
	hostRules []rule
	rulesAt   time.Time
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.listen, "listen", envOr("EGRESS_LISTEN", "127.0.0.1:8791"), "proxy listen addr")
	flag.StringVar(&cfg.server, "server", envOr("MRRIGHT_SERVER", "http://127.0.0.1:8790"), "control plane url")
	flag.StringVar(&cfg.internalTok, "token", os.Getenv("MRRIGHT_INTERNAL_TOKEN"), "internal api token")
	cfg.cacheTTL = 30 * time.Second
	cfg.maxBodyStore = 16 << 10
	flag.Parse()

	p := &Proxy{cfg: cfg}
	// egress 自身转发到目标必须直连(它自己就是代理, 绝不能再走 HTTP_PROXY 环境变量,
	// 否则 docker config.json 注入的宿主代理会让转发全部失败)。
	p.Transport = &http.Transport{
		Proxy:                 nil, // ★ 直连, 不读环境代理
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          64,
	}
	// 上报 server 的 client 同样直连(host.docker.internal 不走代理)。
	p.reportClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}

	srv := &http.Server{Addr: cfg.listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("[egress] Mr.Right egress proxy listening on %s (server=%s)", cfg.listen, cfg.server)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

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

// ---------- host 规则(缓存) ----------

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
		// fail-closed: 拿不到规则时保留旧缓存; 无缓存则返回 nil 并由调用方拒绝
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

// decision: allow | deny(rule) —— 与 core/guard 同语义: priority 升序首中生效。
func (p *Proxy) hostDecision(host string) (string, string) {
	host = strings.ToLower(hostOnly(host))
	rs := p.rules()
	if rs == nil {
		return "deny", "egress rules unavailable (fail-closed)"
	}
	bestPrio, bestAction, bestRule := 1<<30, "allow", ""
	matched := false
	for _, r := range rs {
		if !matchHostRule(r, host) {
			continue
		}
		matched = true
		if r.Prio < bestPrio {
			bestPrio, bestAction, bestRule = r.Prio, r.Action, r.Name
		}
	}
	_ = matched
	return bestAction, bestRule
}

func matchHostRule(r rule, host string) bool {
	switch r.Type {
	case "fuzzy_domain":
		p := strings.ToLower(r.Pattern)
		return host == strings.TrimPrefix(p, ".") || strings.HasSuffix(host, p)
	case "regex":
		// Phase 0: 简化 regex 为子串包含(host 场景够用); 完整 regex 与 server 端 guard 一致
		return strings.Contains(host, strings.ToLower(r.Pattern))
	}
	return false
}

func hostOnly(hostport string) string {
	if i := strings.LastIndex(hostport, ":"); i > 0 && !strings.Contains(hostport[i:], "]") {
		return hostport[:i]
	}
	return hostport
}

// ---------- HTTP 正向代理 ----------

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	host := r.URL.Host
	action, ruleName := p.hostDecision(host)

	if action == "deny" {
		p.reportTraffic(r, host, 0, true, ruleName, nil, nil, time.Since(start))
		log.Printf("[egress] DENY %s %s (%s)", r.Method, r.URL, ruleName)
		http.Error(w, "403 blocked by egress policy: "+ruleName, http.StatusForbidden)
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
	// 经上游代理? Phase 0 直连(沙箱内网可达靶场); 全局代理在 Phase 1 接 settings。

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

// ---------- CONNECT(TLS 隧道, Phase 0 只留元数据) ----------

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	action, ruleName := p.hostDecision(host)
	if action == "deny" {
		p.reportConnect(host, true, ruleName)
		http.Error(w, "403 blocked by egress policy: "+ruleName, http.StatusForbidden)
		return
	}
	target, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		p.reportConnect(host, false, "")
		http.Error(w, "connect failed: "+err.Error(), http.StatusBadGateway)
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

// ---------- 留痕上报 ----------

type trafficReport struct {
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
		Host: host, Method: r.Method, URL: r.URL.String(), StatusCode: code,
		Denied: denied, DenyReason: ruleName,
		ReqBody: clip(reqBody, p.cfg.maxBodyStore), RespBody: clip(respBody, p.cfg.maxBodyStore),
		DurationMs: dur.Milliseconds(),
	}
	p.postReport(rep)
}

func (p *Proxy) reportConnect(host string, denied bool, ruleName string) {
	p.postReport(trafficReport{Host: host, Method: "CONNECT", URL: "https://" + host, Denied: denied, DenyReason: ruleName})
}

func (p *Proxy) postReport(rep trafficReport) {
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
