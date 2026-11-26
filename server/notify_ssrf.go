package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ★ P2-7: 通知外发的 SSRF 防线。
//
// 边界在**即将连上的那个 IP**, 不在用户填的 URL 字符串。只校验提交的 URL
// 挡不住三类攻击:
//   - DNS rebinding: 校验时解析到公网, 拨号时解析到 169.254.169.254;
//   - 重定向: 首跳合法, 302 跳内网;
//   - 多 A 记录: 一个域名同时挂公网与环回, 只看第一个就漏。
//
// 因此防线挂在 DialContext 上, 对**每一个**将要连接的地址逐个判定。
//
// 放行 RFC1918 是刻意的产品决策: 企业自建 webhook(内网 GitLab、钉钉代理)
// 是正常需求, 一刀切禁内网会让功能在真实部署里不可用。拒绝的是环回、
// 链路本地(云元数据)、组播、未指定 —— 这些没有任何合法 webhook 用途。

// metadataIPs 是云厂商元数据端点。即便开了逃生口也**永远拒绝** ——
// 没有任何正当理由让通知渠道去读 IAM 凭据。
var metadataIPs = map[string]bool{
	"169.254.169.254": true, // AWS / Azure / GCP / OpenStack
	"100.100.100.200": true, // 阿里云
	"fd00:ec2::254":   true, // AWS IPv6
}

// checkEgressIP 是默认策略(逃生口关闭)。
func checkEgressIP(ip net.IP) error { return checkEgressIPWith(ip, false) }

// checkEgressIPWith 判定一个即将连接的地址。allowLoopback 是显式逃生口。
func checkEgressIPWith(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return fmt.Errorf("blocked: unparseable address")
	}
	// 元数据优先判定, 且不受逃生口影响。
	if metadataIPs[ip.String()] {
		return fmt.Errorf("blocked: cloud metadata endpoint %s is never a valid notification target", ip)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("blocked: link-local address %s", ip)
	}
	if ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("blocked: multicast address %s", ip)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("blocked: unspecified address %s", ip)
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("blocked: loopback address %s (set notify.allow_loopback to permit local debugging)", ip)
	}
	return nil
}

// validateNotifyURL 只接受绝对 http(s) URL —— file/gopher/data 等协议
// 可被用来读本地文件或触发非预期协议处理。
func validateNotifyURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http and https URLs are allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("URL must include a host")
	}
	return nil
}

// checkRedirectHost 拒绝跨主机与协议降级的重定向。
// 同主机换路径是正常 webhook 行为(如 Slack 的 301), 放行。
func checkRedirectHost(from, to string) error {
	a, err := url.Parse(from)
	if err != nil {
		return fmt.Errorf("blocked redirect: bad origin URL")
	}
	b, err := url.Parse(to)
	if err != nil {
		return fmt.Errorf("blocked redirect: bad target URL")
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return fmt.Errorf("blocked redirect to a different host: %s -> %s", a.Hostname(), b.Hostname())
	}
	if a.Scheme == "https" && b.Scheme != "https" {
		return fmt.Errorf("blocked redirect downgrading https to %s", b.Scheme)
	}
	if b.Scheme != "http" && b.Scheme != "https" {
		return fmt.Errorf("blocked redirect to scheme %s", b.Scheme)
	}
	return nil
}

// notifyTransport 在拨号阶段逐个校验解析出的地址。
type notifyTransport struct {
	base          *http.Transport
	allowLoopback bool
}

func (t *notifyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(r)
}

func (t *notifyTransport) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("blocked: malformed dial address %q", addr)
	}
	// ★ 对**全部**解析结果设防, 不是只看第一个。
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		// 解析不了就直连原地址(可能是字面 IP), 交给下面的字面量判定。
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return nil, fmt.Errorf("blocked: cannot resolve %s: %w", host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("blocked: %s resolved to no address", host)
	}
	for _, ip := range ips {
		if err := checkEgressIPWith(ip, t.allowLoopback); err != nil {
			return nil, fmt.Errorf("notification egress refused for %s: %w", host, err)
		}
	}
	// 用**已校验过的 IP** 拨号, 消除校验与连接之间的 rebinding 窗口。
	var d net.Dialer
	var lastErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// newNotifyHTTPClient 构造带 SSRF 防线的通知客户端。
func newNotifyHTTPClient(allowLoopback bool) *http.Client {
	base := &http.Transport{
		// 控制面外发与 LLM 同一原则: 不读环境代理(容器内必然 refused)。
		Proxy:               nil,
		MaxIdleConns:        8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	tr := &notifyTransport{base: base, allowLoopback: allowLoopback}
	base.DialContext = tr.dialContext
	var origin string
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("blocked: too many redirects")
			}
			if len(via) == 0 {
				return nil
			}
			origin = via[0].URL.String()
			return checkRedirectHost(origin, req.URL.String())
		},
	}
}

// maskNotifyURL 掩码 webhook 里的凭据, 保留主机供排障。
// 六种渠道的 token 位置各不相同, 统一按"路径末段 + query 值 + userinfo"处理。
func maskNotifyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// 解析不了就整体保守掩码, 宁可少显示也不泄露。
		if len(raw) > 12 {
			return raw[:8] + "****"
		}
		return "****"
	}
	// ★ 手工拼串而非 u.String(): 后者会把掩码里的 '*' 百分号编码成 %2A,
	// 运维在投递历史里看到 "XXXX%2A%2A%2A%2A" 根本读不懂。掩码要可读。
	var sb strings.Builder
	sb.WriteString(u.Scheme + "://")
	if u.User != nil {
		sb.WriteString("****:****@")
	}
	sb.WriteString(u.Host)
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	if len(segs) > 0 && segs[len(segs)-1] != "" {
		last := segs[len(segs)-1]
		if len(last) > 8 {
			segs[len(segs)-1] = last[:4] + "****"
		} else {
			segs[len(segs)-1] = "****"
		}
		sb.WriteString("/" + strings.Join(segs, "/"))
	}
	if q := u.Query(); len(q) > 0 {
		parts := make([]string, 0, len(q))
		for k, vs := range q {
			for _, v := range vs {
				if v == "" {
					parts = append(parts, k+"=")
				} else {
					parts = append(parts, k+"=****")
				}
			}
		}
		sort.Strings(parts)
		sb.WriteString("?" + strings.Join(parts, "&"))
	}
	return sb.String()
}

// redactNotifyError 把错误正文里回显的完整 URL 换成掩码版。
// provider 的 net/http 错误常把整个 URL(含 token)写进消息。
func redactNotifyError(msg, rawURL string) string {
	if msg == "" {
		return msg
	}
	if rawURL != "" {
		msg = strings.ReplaceAll(msg, rawURL, maskNotifyURL(rawURL))
		// URL 可能被转义或截断, 再按 token 片段兜一次。
		if u, err := url.Parse(rawURL); err == nil {
			segs := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(segs) > 0 {
				last := segs[len(segs)-1]
				if len(last) > 8 {
					msg = strings.ReplaceAll(msg, last, "****")
				}
			}
			for _, vs := range u.Query() {
				for _, v := range vs {
					if len(v) > 6 {
						msg = strings.ReplaceAll(msg, v, "****")
					}
				}
			}
		}
	}
	return msg
}
