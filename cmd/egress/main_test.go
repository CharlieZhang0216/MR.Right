package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/charliezhang0216/mr.right/core/scope"
)

// testTaskID / testToken: 测试身份常量。ADR-015 后放行决策按任务,
// 所有测试请求必须携带合法凭据(taskID + internal token)。
const (
	testTaskID = "task-aaaa-1111"
	testToken  = "test-internal-token"
)

// newTestProxy: 预填缓存(rules/该任务 scope)的 Proxy, 不触发网络拉取。
// cacheTTL 设 1 小时 + 时间戳设为 now, 保证命中缓存分支。
func newTestProxy(rules []rule, scopeItems []string) *Proxy {
	p := &Proxy{cfg: config{cacheTTL: time.Hour, internalTok: testToken}}
	p.hostRules = rules
	p.rulesAt = time.Now()
	p.taskScopes = []taskScope{{taskID: testTaskID, entries: scope.Parse(scopeItems)}}
	p.scopeAt = time.Now()
	return p
}

func testCred() proxyCred { return proxyCred{taskID: testTaskID, ok: true} }

func vendorRules() []rule {
	return []rule{
		{Name: "[vendor] .gov", Target: "host", Type: "fuzzy_domain", Pattern: ".gov", Action: "deny", Prio: 1, Enabled: true},
		{Name: "[vendor] .mil", Target: "host", Type: "fuzzy_domain", Pattern: ".mil", Action: "deny", Prio: 1, Enabled: true},
	}
}

// ---------- resolveAndAuthorize: fail-closed scope 白名单 ----------

func TestResolveAndAuthorize_InScopeIPAllowed(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"93.184.216.34", "10.0.0.0/8"})
	for _, hp := range []string{"93.184.216.34:443", "93.184.216.34:80", "10.1.2.3:8080"} {
		ips, deny := p.resolveAndAuthorize(hp, testCred())
		if deny != "" {
			t.Errorf("%s 应放行, 实被拒: %s", hp, deny)
		}
		if len(ips) == 0 {
			t.Errorf("%s 放行但无解析 IP", hp)
		}
	}
}

func TestResolveAndAuthorize_OutOfScopeIPDenied(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"93.184.216.34"})
	_, deny := p.resolveAndAuthorize("8.8.8.8:443", testCred())
	if deny == "" {
		t.Error("scope 外 IP 必须被拒(fail-closed)")
	}
}

func TestResolveAndAuthorize_EmptyScopeFailClosed(t *testing.T) {
	// 无运行中任务 scope → 一切拒绝。这是 egress 最核心的安全默认。
	p := newTestProxy(vendorRules(), nil)
	for _, hp := range []string{"8.8.8.8:443", "93.184.216.34:80", "10.0.0.1:22"} {
		if _, deny := p.resolveAndAuthorize(hp, testCred()); deny == "" {
			t.Errorf("空 scope 下 %s 应 fail-closed 拒绝", hp)
		}
	}
}

func TestResolveAndAuthorize_PortConstraint(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4:8443"})
	if _, deny := p.resolveAndAuthorize("1.2.3.4:8443", testCred()); deny != "" {
		t.Errorf("匹配端口应放行, got deny=%s", deny)
	}
	if _, deny := p.resolveAndAuthorize("1.2.3.4:443", testCred()); deny == "" {
		t.Error("端口不符应拒绝")
	}
}

func TestResolveAndAuthorize_VendorBlacklistBeatsScope(t *testing.T) {
	// 即使 scope 显式包含 .gov, 厂商黑名单仍优先 deny(黑名单在 scope 判定之前)
	p := newTestProxy(vendorRules(), []string{"www.fbi.gov"})
	_, deny := p.resolveAndAuthorize("www.fbi.gov:443", testCred())
	if deny == "" {
		t.Error("厂商黑名单必须优先于 scope 白名单")
	}
	if deny != "[vendor] .gov" {
		t.Errorf("应命中 .gov 黑名单规则, got %q", deny)
	}
}

func TestResolveAndAuthorize_CIDRScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"192.168.0.0/16"})
	if _, deny := p.resolveAndAuthorize("192.168.55.7:80", testCred()); deny != "" {
		t.Errorf("CIDR 内 IP 应放行, got %s", deny)
	}
	if _, deny := p.resolveAndAuthorize("192.169.1.1:80", testCred()); deny == "" {
		t.Error("CIDR 外 IP 应拒绝")
	}
}

func TestRuleDeny_DisabledRuleIgnored(t *testing.T) {
	p := newTestProxy([]rule{
		{Name: "off", Target: "host", Type: "fuzzy_domain", Pattern: ".gov", Action: "deny", Prio: 1, Enabled: false},
	}, []string{"www.fbi.gov"})
	if reason := p.ruleDeny("www.fbi.gov"); reason != "" {
		t.Errorf("停用规则不应触发 deny, got %q", reason)
	}
}

// ---------- 纯函数 helper ----------

func TestSplitHostPort(t *testing.T) {
	cases := []struct{ in, host, port string }{
		{"example.com:443", "example.com", "443"},
		{"1.2.3.4:80", "1.2.3.4", "80"},
		{"[::1]:8080", "::1", "8080"},
		{"[2400:3200::1]", "2400:3200::1", ""},
		{"noport", "noport", ""},
	}
	for _, c := range cases {
		h, p := splitHostPort(c.in)
		if h != c.host || p != c.port {
			t.Errorf("splitHostPort(%q) = (%q,%q), want (%q,%q)", c.in, h, p, c.host, c.port)
		}
	}
}

func TestHostOnly(t *testing.T) {
	cases := map[string]string{
		"example.com:443": "example.com",
		"example.com":     "example.com",
		"1.2.3.4:80":      "1.2.3.4",
	}
	for in, want := range cases {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchHostRule(t *testing.T) {
	cases := []struct {
		typ, pattern, host string
		want               bool
	}{
		{"fuzzy_domain", ".gov", "www.fbi.gov", true},
		{"fuzzy_domain", ".gov", "fbi.gov", true},
		{"fuzzy_domain", ".gov", "gov.example.com", false},
		{"fuzzy_domain", "example.com", "example.com", true},
		{"regex", "evil", "notevil.com", true}, // Unanchored regexp intentionally permits substring matches.
		{"regex", "evil", "good.com", false},
		{"unknown", "x", "x", false},
	}
	for _, c := range cases {
		r := rule{Type: c.typ, Pattern: c.pattern}
		if got := matchHostRule(r, c.host); got != c.want {
			t.Errorf("matchHostRule(%s,%q,%q) = %v, want %v", c.typ, c.pattern, c.host, got, c.want)
		}
	}
}

// ---------- SOCKS 拒绝路径(net.Pipe, 验证 ACL 真正接入 SOCKS) ----------

// socks5Request 构造 SOCKS5 CONNECT 请求(IPv4)。
func socks5Request(ip string, port uint16) []byte {
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(ip).To4()...)
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	return append(req, pb...)
}

// socks5AuthPkt: RFC1929 认证包(与 greeting 分开发 —— net.Pipe 无缓冲,
// 一次 Write 会阻塞到对端全部读完, greeting+auth 连发会死锁)。
func socks5AuthPkt(user, pass string) []byte {
	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, []byte(user)...)
	auth = append(auth, byte(len(pass)))
	return append(auth, []byte(pass)...)
}

// socks5Handshake: greeting → 读 method 选择 → auth → 读认证结果。
func socks5Handshake(t *testing.T, client net.Conn, user, pass string) {
	t.Helper()
	client.Write([]byte{0x05, 0x01, 0x02})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(client, greet); err != nil {
		t.Fatalf("读 greeting 响应失败: %v", err)
	}
	if greet[0] != 0x05 || greet[1] != 0x02 {
		t.Fatalf("greeting 应选 user/pass(0x02), got %x", greet)
	}
	client.Write(socks5AuthPkt(user, pass))
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(client, authResp); err != nil {
		t.Fatalf("读 auth 响应失败: %v", err)
	}
	if authResp[1] != 0x00 {
		t.Fatalf("认证应成功, got %x", authResp)
	}
}

func TestHandleSOCKS5_DeniedOutOfScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"}) // 9.9.9.9 不在 scope
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()

	client.SetDeadline(time.Now().Add(3 * time.Second))
	socks5Handshake(t, client, testTaskID, testToken)
	// 发 CONNECT 到 scope 外 IP, 期望被拒(reply[1] != 0)
	client.Write(socks5Request("9.9.9.9", 443))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("读 connect 响应失败: %v", err)
	}
	if reply[1] == 0x00 {
		t.Error("SOCKS5 对 scope 外目标不应返回 success")
	}
	<-done
}

// ★ ADR-015 核心隔离测试: 双任务并发, A 的凭据打 B 的目标必须被拒。
func TestResolveAndAuthorize_TaskIsolation(t *testing.T) {
	p := &Proxy{cfg: config{cacheTTL: time.Hour, internalTok: testToken}}
	p.hostRules = vendorRules()
	p.rulesAt = time.Now()
	p.taskScopes = []taskScope{
		{taskID: "task-A", entries: scope.Parse([]string{"10.0.0.1"})},
		{taskID: "task-B", entries: scope.Parse([]string{"10.0.0.2"})},
	}
	p.scopeAt = time.Now()

	credA := proxyCred{taskID: "task-A", ok: true}
	credB := proxyCred{taskID: "task-B", ok: true}
	// 各自目标放行
	if _, deny := p.resolveAndAuthorize("10.0.0.1:80", credA); deny != "" {
		t.Errorf("A 打自己目标应放行: %s", deny)
	}
	if _, deny := p.resolveAndAuthorize("10.0.0.2:80", credB); deny != "" {
		t.Errorf("B 打自己目标应放行: %s", deny)
	}
	// 交叉必须拒(旧并集语义下会放行 —— 这正是本次修的漏洞)
	if _, deny := p.resolveAndAuthorize("10.0.0.2:80", credA); deny == "" {
		t.Error("A 凭据打 B 目标必须被拒(并集互扩漏洞)")
	}
	if _, deny := p.resolveAndAuthorize("10.0.0.1:80", credB); deny == "" {
		t.Error("B 凭据打 A 目标必须被拒")
	}
	// 无凭据一律拒
	if _, deny := p.resolveAndAuthorize("10.0.0.1:80", proxyCred{}); deny == "" {
		t.Error("无凭据必须被拒(fail-closed)")
	}
}

// 凭据校验: 错 token / 不在运行列表的任务 ID 一律拒。
func TestVerifyCred(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"})
	if c := p.verifyCred(testTaskID, testToken); !c.ok {
		t.Error("合法凭据应通过")
	}
	if c := p.verifyCred(testTaskID, "wrong-token"); c.ok {
		t.Error("错 token 必须拒")
	}
	if c := p.verifyCred("task-not-running", testToken); c.ok {
		t.Error("不在运行 scope 列表的任务必须拒")
	}
	if c := p.verifyCred("", testToken); c.ok {
		t.Error("空 taskID 必须拒")
	}
}

// SOCKS5 无认证方法(只声明 no-auth)必须被拒 —— 身份即授权边界。
func TestHandleSOCKS5_NoAuthRejected(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write([]byte{0x05, 0x01, 0x00}) // 只声明 no-auth
	greet := make([]byte, 2)
	if _, err := io.ReadFull(client, greet); err != nil {
		t.Fatalf("读 greeting 失败: %v", err)
	}
	if greet[1] != 0xFF {
		t.Errorf("no-auth 应被拒(0xFF), got %x", greet)
	}
	<-done
}

// SOCKS5 错凭据: 认证阶段失败。
func TestHandleSOCKS5_BadCredRejected(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write([]byte{0x05, 0x01, 0x02})
	greet := make([]byte, 2)
	io.ReadFull(client, greet)
	client.Write(socks5AuthPkt(testTaskID, "wrong-token"))
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(client, authResp); err != nil {
		t.Fatalf("读 auth 响应失败: %v", err)
	}
	if authResp[1] == 0x00 {
		t.Error("错 token 认证不应成功")
	}
	<-done
}

// HTTP 代理凭据解析。
func TestCredFromBasic(t *testing.T) {
	h := "Basic " + base64.StdEncoding.EncodeToString([]byte(testTaskID+":"+testToken))
	u, pw, ok := credFromBasic(h)
	if !ok || u != testTaskID || pw != testToken {
		t.Errorf("basic 解析失败: %q %q %v", u, pw, ok)
	}
	if _, _, ok := credFromBasic("Bearer xyz"); ok {
		t.Error("非 Basic 应拒")
	}
	if _, _, ok := credFromBasic("Basic !!!"); ok {
		t.Error("非法 base64 应拒")
	}
}

// socks4aRequest 构造 SOCKS4a CONNECT 请求(远程域名解析形态: IP=0.0.0.x + 域名)。
// userid 携带 "taskID:token" 身份(ADR-015)。
func socks4aRequest(domain string, port uint16, userid string) []byte {
	req := []byte{0x04, 0x01}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	req = append(req, pb...)
	req = append(req, 0, 0, 0, 1) // 0.0.0.1 → SOCKS4a
	req = append(req, []byte(userid)...)
	req = append(req, 0) // USERID NUL
	req = append(req, []byte(domain)...)
	req = append(req, 0) // 域名 NUL 结尾
	return req
}

func TestHandleSOCKS4_DeniedOutOfScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()

	client.SetDeadline(time.Now().Add(3 * time.Second))
	// SOCKS4 域名走远程解析; 用 .mil 域名触发厂商黑名单(在 DNS 之前 deny)
	client.Write(socks4aRequest("base.mil", 443, testTaskID+":"+testToken))
	reply := make([]byte, 8)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("读 SOCKS4 响应失败: %v", err)
	}
	if reply[1] == 0x5A { // 0x5A = granted
		t.Error("SOCKS4 对黑名单域名不应 granted")
	}
	<-done
}

// SOCKS4 无身份 USERID → 拒绝(即使目标在某个任务 scope 里)。
func TestHandleSOCKS4_NoCredRejected(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write(socks4aRequest("target.example", 443, ""))
	reply := make([]byte, 8)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("读 SOCKS4 响应失败: %v", err)
	}
	if reply[1] == 0x5A {
		t.Error("无身份 SOCKS4 不应 granted")
	}
	<-done
}

func TestRespBodyLimit_FrontendGetsLargerCap(t *testing.T) {
	p := &Proxy{cfg: config{maxBodyStore: 16 << 10, frontendBodyStore: 512 << 10}}
	for _, path := range []string{"/app.js", "/admin.js", "/bundle.mjs", "/index.html", "/", "/admin.html"} {
		if got := p.respBodyLimit(path); got != 512<<10 {
			t.Errorf("前端路径 %s 应放宽到 512KB, got %d", path, got)
		}
	}
	for _, path := range []string{"/api/orders", "/api/me", "/styles.css", "/logo.png"} {
		if got := p.respBodyLimit(path); got != 16<<10 {
			t.Errorf("非前端路径 %s 应维持 16KB, got %d", path, got)
		}
	}
}

func TestRespBodyLimit_FallbackWhenUnset(t *testing.T) {
	p := &Proxy{cfg: config{maxBodyStore: 16 << 10}} // frontendBodyStore 未配置
	if got := p.respBodyLimit("/app.js"); got != 16<<10 {
		t.Errorf("未配置时应回退通用上限, got %d", got)
	}
}

// scope 写域名、工具以解析后 IP 出网(proxychains/nmap 形态)须命中。
func TestResolveAndAuthorize_ResolvedIPMatchesDomainScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"localhost"})
	// localhost 解析 127.0.0.1; 以 IP 形态请求应命中域名条目
	if _, deny := p.resolveAndAuthorize("127.0.0.1:80", testCred()); deny != "" {
		t.Errorf("域名 scope 应覆盖其解析 IP: %s", deny)
	}
	// 无关 IP 仍拒
	if _, deny := p.resolveAndAuthorize("8.8.8.8:80", testCred()); deny == "" {
		t.Error("无关 IP 不应命中 localhost scope")
	}
}

// ---------- CONNECT 隧道明文 HTTP 嗅探(回归修复: 隧道内请求须可佐证) ----------

func TestIsHTTPMethodStart(t *testing.T) {
	for _, b := range []byte{'G', 'P', 'D', 'H', 'O', 'T', 'C'} {
		if !isHTTPMethodStart(b) {
			t.Errorf("方法首字母 %c 应识别为 HTTP", b)
		}
	}
	// TLS handshake 首字节与二进制不应识别
	for _, b := range []byte{0x16, 0x00, 0xff, 'x'} {
		if isHTTPMethodStart(b) {
			t.Errorf("非 HTTP 首字节 0x%x 不应识别", b)
		}
	}
}

func TestParseRespHead(t *testing.T) {
	raw := []byte("HTTP/1.1 302 Found\r\nSet-Cookie: session_token=abc; Secure\r\nContent-Length: 5\r\n\r\nhello")
	code, body := parseRespHead(raw)
	if code != 302 {
		t.Errorf("状态码应为 302, got %d", code)
	}
	if string(body) != "hello" {
		t.Errorf("响应体应为 hello, got %q", body)
	}
	// 无头体分隔: 不崩溃, 返回原样
	if c, _ := parseRespHead([]byte("garbage")); c != 0 {
		t.Error("无完整头应返回 0")
	}
}

func TestReadTunnelResponse_ContentLength(t *testing.T) {
	ch := make(chan []byte, 4)
	ch <- []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel")
	ch <- []byte("lo")
	close(ch)
	got := readTunnelResponse(ch)
	if !bytes.Contains(got, []byte("hello")) {
		t.Errorf("应读满 Content-Length 体, got %q", got)
	}
}

func TestReadTunnelResponse_Chunked(t *testing.T) {
	ch := make(chan []byte, 2)
	ch <- []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	close(ch)
	got := readTunnelResponse(ch)
	if !bytes.Contains(got, []byte("0\r\n\r\n")) {
		t.Errorf("chunked 应读到终止块, got %q", got)
	}
}

func TestReadTunnelResponse_NoBody(t *testing.T) {
	ch := make(chan []byte, 1)
	ch <- []byte("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n")
	close(ch)
	got := readTunnelResponse(ch)
	if !bytes.Contains(got, []byte("302")) {
		t.Errorf("无体响应应返回头部, got %q", got)
	}
}
