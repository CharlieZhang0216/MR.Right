package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/charliezhang0216/mr.right/core/scope"
)

// newTestProxy: 预填缓存(rules/scope)的 Proxy, 使 resolveAndAuthorize 不触发网络拉取。
// cacheTTL 设 1 小时 + 时间戳设为 now, 保证命中缓存分支。
func newTestProxy(rules []rule, scopeItems []string) *Proxy {
	p := &Proxy{cfg: config{cacheTTL: time.Hour}}
	p.hostRules = rules
	p.rulesAt = time.Now()
	p.rawScopes = scopeItems
	p.entries = scope.Parse(scopeItems)
	p.scopeAt = time.Now()
	return p
}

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
		ips, deny := p.resolveAndAuthorize(hp)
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
	_, deny := p.resolveAndAuthorize("8.8.8.8:443")
	if deny == "" {
		t.Error("scope 外 IP 必须被拒(fail-closed)")
	}
}

func TestResolveAndAuthorize_EmptyScopeFailClosed(t *testing.T) {
	// 无运行中任务 scope → 一切拒绝。这是 egress 最核心的安全默认。
	p := newTestProxy(vendorRules(), nil)
	for _, hp := range []string{"8.8.8.8:443", "93.184.216.34:80", "10.0.0.1:22"} {
		if _, deny := p.resolveAndAuthorize(hp); deny == "" {
			t.Errorf("空 scope 下 %s 应 fail-closed 拒绝", hp)
		}
	}
}

func TestResolveAndAuthorize_PortConstraint(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4:8443"})
	if _, deny := p.resolveAndAuthorize("1.2.3.4:8443"); deny != "" {
		t.Errorf("匹配端口应放行, got deny=%s", deny)
	}
	if _, deny := p.resolveAndAuthorize("1.2.3.4:443"); deny == "" {
		t.Error("端口不符应拒绝")
	}
}

func TestResolveAndAuthorize_VendorBlacklistBeatsScope(t *testing.T) {
	// 即使 scope 显式包含 .gov, 厂商黑名单仍优先 deny(黑名单在 scope 判定之前)
	p := newTestProxy(vendorRules(), []string{"www.fbi.gov"})
	_, deny := p.resolveAndAuthorize("www.fbi.gov:443")
	if deny == "" {
		t.Error("厂商黑名单必须优先于 scope 白名单")
	}
	if deny != "[vendor] .gov" {
		t.Errorf("应命中 .gov 黑名单规则, got %q", deny)
	}
}

func TestResolveAndAuthorize_CIDRScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"192.168.0.0/16"})
	if _, deny := p.resolveAndAuthorize("192.168.55.7:80"); deny != "" {
		t.Errorf("CIDR 内 IP 应放行, got %s", deny)
	}
	if _, deny := p.resolveAndAuthorize("192.169.1.1:80"); deny == "" {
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
		{"regex", "evil", "notevil.com", true}, // egress 的 regex 简化为子串包含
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

func TestHandleSOCKS5_DeniedOutOfScope(t *testing.T) {
	p := newTestProxy(vendorRules(), []string{"1.2.3.4"}) // 9.9.9.9 不在 scope
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan struct{})
	go func() { defer close(done); p.handleSOCKS(server) }()

	client.SetDeadline(time.Now().Add(3 * time.Second))
	// 握手: 发 greeting, 收 method 选择
	client.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(client, greet); err != nil {
		t.Fatalf("读 greeting 响应失败: %v", err)
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("greeting 响应异常: %x", greet)
	}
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

// socks4aRequest 构造 SOCKS4a CONNECT 请求(远程域名解析形态: IP=0.0.0.x + 域名)。
func socks4aRequest(domain string, port uint16) []byte {
	req := []byte{0x04, 0x01}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	req = append(req, pb...)
	req = append(req, 0, 0, 0, 1) // 0.0.0.1 → SOCKS4a
	req = append(req, 0)          // USERID 空 + NUL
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
	client.Write(socks4aRequest("base.mil", 443))
	reply := make([]byte, 8)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("读 SOCKS4 响应失败: %v", err)
	}
	if reply[1] == 0x5A { // 0x5A = granted
		t.Error("SOCKS4 对黑名单域名不应 granted")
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
