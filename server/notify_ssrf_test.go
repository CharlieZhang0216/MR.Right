package server

import (
	"context"
	"net"
	"strings"
	"testing"
)

// ★ P2-7: 通知外发的 SSRF 防线。
//
// 为什么必须在**拨号阶段**设防, 而不是只校验用户填的 URL:
//  1. DNS rebinding —— 校验时解析到公网 IP, 真正拨号时解析到 169.254.169.254;
//  2. 重定向 —— 首跳合法, 302 跳到内网;
//  3. 解析多地址 —— 一个域名同时有公网与环回 A 记录, 校验只看第一个。
//
// 只在"提交配置时校验 URL"挡不住上面任何一条。真正的边界是**即将连上的那个 IP**。
//
// 放行 RFC1918 是刻意的: 企业自建 webhook(内网 GitLab/钉钉代理)是正常需求,
// 一刀切禁内网会让功能在真实部署里不可用。拒绝的是环回、链路本地(云元数据)、
// 组播与未指定地址 —— 这些没有任何合法的 webhook 用途。
func TestSSRFGuardBlocksLoopbackAndMetadata(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "::",
		"169.254.169.254", // 云元数据: 偷 IAM 凭据的经典目标
		"169.254.1.1", "fe80::1",
		"224.0.0.1", "ff02::1", // 组播
		"100.100.100.200", // 阿里云元数据
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("fixture bug: %s is not an IP", s)
		}
		if err := checkEgressIP(ip); err == nil {
			t.Errorf("%s must be blocked for outbound notifications", s)
		}
	}
}

func TestSSRFGuardAllowsPublicAndPrivateEnterprise(t *testing.T) {
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "203.0.113.10", "2001:4860:4860::8888",
		// RFC1918: 企业自建 webhook 的正常部署形态, 不能一刀切禁掉
		"10.0.0.5", "172.16.3.4", "192.168.1.20",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("fixture bug: %s is not an IP", s)
		}
		if err := checkEgressIP(ip); err != nil {
			t.Errorf("%s must be allowed (enterprise self-hosted webhook): %v", s, err)
		}
	}
}

// 逃生口: 确实需要打环回(本机调试)时显式开启, 默认关闭。
func TestSSRFGuardEscapeHatchIsOptIn(t *testing.T) {
	if err := checkEgressIPWith(net.ParseIP("127.0.0.1"), false); err == nil {
		t.Fatal("loopback must be blocked by default")
	}
	if err := checkEgressIPWith(net.ParseIP("127.0.0.1"), true); err != nil {
		t.Errorf("explicit escape hatch must allow loopback: %v", err)
	}
	// ★ 逃生口只放开环回/私网, **云元数据永远拒绝** —— 没有任何正当理由
	// 让通知渠道去读 IAM 凭据。
	if err := checkEgressIPWith(net.ParseIP("169.254.169.254"), true); err == nil {
		t.Error("metadata endpoint must stay blocked even with the escape hatch on")
	}
	if err := checkEgressIPWith(net.ParseIP("100.100.100.200"), true); err == nil {
		t.Error("aliyun metadata must stay blocked even with the escape hatch on")
	}
}

// 跨主机重定向必须拒绝: 首跳合法不代表下一跳合法。
func TestNotifyRedirectsAcrossHostsAreRejected(t *testing.T) {
	cases := []struct {
		from, to string
		wantErr  bool
	}{
		{"https://hooks.example.com/a", "https://hooks.example.com/b", false},
		{"https://hooks.example.com/a", "https://evil.example.com/a", true},
		{"https://hooks.example.com/a", "http://hooks.example.com/a", true}, // 降级到明文
		{"https://hooks.example.com:443/a", "https://hooks.example.com/b", false},
		{"https://hooks.example.com/a", "https://127.0.0.1/a", true},
	}
	for _, c := range cases {
		err := checkRedirectHost(c.from, c.to)
		if c.wantErr && err == nil {
			t.Errorf("redirect %s -> %s must be rejected", c.from, c.to)
		}
		if !c.wantErr && err != nil {
			t.Errorf("same-host redirect %s -> %s must be allowed: %v", c.from, c.to, err)
		}
	}
}

// URL 校验: 只接受 http(s), 拒绝 file/gopher 等可被用来读本地文件的协议。
func TestNotifyURLSchemeValidation(t *testing.T) {
	bad := []string{
		"", "not a url", "file:///etc/passwd", "gopher://x/", "ftp://x/",
		"javascript:alert(1)", "data:text/plain,hi", "//x/y", "/relative",
	}
	for _, u := range bad {
		if err := validateNotifyURL(u); err == nil {
			t.Errorf("URL %q must be rejected", u)
		}
	}
	for _, u := range []string{"https://hooks.example.com/x", "http://10.0.0.5:8080/hook"} {
		if err := validateNotifyURL(u); err != nil {
			t.Errorf("URL %q must be accepted: %v", u, err)
		}
	}
}

// 拨号阶段的防线必须真的挂在 http.Client 上, 而不是只有一个没人调用的函数。
func TestNotifyClientEnforcesGuardAtDialTime(t *testing.T) {
	cli := newNotifyHTTPClient(false)
	if cli.Transport == nil {
		t.Fatal("notify client must have a custom transport")
	}
	tr, ok := cli.Transport.(*notifyTransport)
	if !ok {
		t.Fatal("notify client must use the guarded transport")
	}
	// 直接拨环回: 必须在建立连接前被拒。
	_, err := tr.dialContext(context.Background(), "tcp", "127.0.0.1:9")
	if err == nil {
		t.Fatal("dialing loopback must be refused at dial time")
	}
	if !strings.Contains(err.Error(), "blocked") && !strings.Contains(err.Error(), "refused") {
		t.Errorf("error must explain the block, got %v", err)
	}
	// 重定向策略必须挂上。
	if cli.CheckRedirect == nil {
		t.Error("notify client must set a redirect policy")
	}
}

// 凭据掩码: webhook URL 里的 token 不得出现在日志/投递历史里。
func TestNotifyCredentialMasking(t *testing.T) {
	cases := []struct{ in, mustNotContain string }{
		{"https://hooks.slack.com/services/T000/B000/XXXXXXXXsecret", "XXXXXXXXsecret"},
		{"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc-secret-key", "abc-secret-key"},
		{"https://open.feishu.cn/open-apis/bot/v2/hook/abcd-secret", "abcd-secret"},
		{"https://user:pass-secret@hooks.example.com/x", "pass-secret"},
		{"https://discord.com/api/webhooks/123456/tok-secret", "tok-secret"},
	}
	for _, c := range cases {
		got := maskNotifyURL(c.in)
		if strings.Contains(got, c.mustNotContain) {
			t.Errorf("masking leaked a credential: %q -> %q", c.in, got)
		}
		if !strings.Contains(got, "****") {
			t.Errorf("masked output must show it was redacted: %q", got)
		}
	}
	// 主机名要保留, 否则运维无法判断是哪个渠道出问题。
	if !strings.Contains(maskNotifyURL("https://hooks.slack.com/services/T/B/secret"), "hooks.slack.com") {
		t.Error("host must stay visible for troubleshooting")
	}
}

// 错误正文脱敏: provider 回显的 URL/密钥不得原样进投递历史。
func TestNotifyErrorRedaction(t *testing.T) {
	secret := "super-secret-token"
	raw := `Post "https://hooks.example.com/services/` + secret + `": dial tcp: connection refused`
	got := redactNotifyError(raw, "https://hooks.example.com/services/"+secret)
	if strings.Contains(got, secret) {
		t.Errorf("error redaction leaked the token: %q", got)
	}
	if !strings.Contains(got, "connection refused") {
		t.Errorf("useful diagnostic must survive redaction: %q", got)
	}
}
