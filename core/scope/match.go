// Package scope: 授权范围(scope)匹配 —— egress fail-closed 白名单的判定核心。
//
// scope 条目语法(用户在任务创建时给出, 逗号分隔):
//
//	example.com          域名(含子域, 后缀匹配)
//	.example.com         同上, 显式子域通配
//	1.2.3.4              单个 IPv4
//	1.2.3.4:8080         IPv4 + 端口(端口必须一致)
//	10.0.0.0/24          CIDR 网段
//	mr-range             容器别名(按主机名字面匹配)
//
// 判定原则(ADR-012 外网扫描安全地基):
//   - 默认拒绝: 不在 scope 内的一切 host 一律 deny。
//   - DNS pinning: 域名条目匹配成功后, egress 还会把解析出的 IP 与 scope 中的
//     IP/CIDR 条目交叉校验由调用方完成; 本包只做字面/语义匹配。
//   - 端口约束: scope 条目带端口时, 请求端口必须一致; 不带端口则任意端口放行。
package scope

import (
	"net"
	"strings"
)

// Entry 是一条解析后的 scope 规则。
type Entry struct {
	Raw      string // 原始条目(留痕用)
	Host     string // 小写主机名 / IP 字面量(不含端口)
	Port     string // 端口约束, 空 = 任意
	IsIP     bool
	IsCIDR   bool
	Net      *net.IPNet // IsCIDR 时有效
	MatchSub bool       // 域名后缀匹配(含子域)
}

// Parse 把 scope 字符串列表解析为规则集。非法条目被忽略(建任务时已校验)。
func Parse(items []string) []Entry {
	out := make([]Entry, 0, len(items))
	for _, it := range items {
		if e, ok := parseOne(it); ok {
			out = append(out, e)
		}
	}
	return out
}

func parseOne(s string) (Entry, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return Entry{}, false
	}
	e := Entry{Raw: s}
	host, port := s, ""
	// 拆分 host[:port]。注意 IPv6 含多个冒号, 必须先整体判定 IP/CIDR 再考虑端口拆分:
	//   [::1]:443 / [::1]      → 方括号形式
	//   2400:3200::1           → 裸 IPv6(不拆端口)
	//   8.8.8.0/24 / fd00::/8  → CIDR(不拆端口)
	//   1.2.3.4:80 / a.com:443 → IPv4:port / domain:port
	switch {
	case strings.HasPrefix(s, "["):
		if i := strings.Index(s, "]:"); i > 0 {
			host, port = s[1:i], s[i+2:]
		} else {
			host = strings.Trim(s, "[]")
		}
	case func() bool { _, _, err := net.ParseCIDR(s); return err == nil }():
		host = s // CIDR(IPv4 或 IPv6)
	case net.ParseIP(s) != nil:
		host = s // 裸 IP(IPv4 或 IPv6)
	default:
		if i := strings.LastIndex(s, ":"); i > 0 {
			host, port = s[:i], s[i+1:]
		}
	}
	e.Host, e.Port = host, port

	if _, ipnet, err := net.ParseCIDR(host); err == nil {
		e.IsCIDR, e.Net = true, ipnet
		return e, true
	}
	if ip := net.ParseIP(host); ip != nil {
		e.IsIP = true
		return e, true
	}
	// 域名(含点或纯别名): 后缀匹配(含子域)。显式前导点等价。
	e.MatchSub = true
	e.Host = strings.TrimPrefix(e.Host, ".")
	return e, e.Host != ""
}

// MatchHost 判断 hostport(如 "example.com:443" / "1.2.3.4:80")是否在 scope 内。
// resolved 是域名条目命中后 DNS 解析出的 IP 列表(可为空, IP 字面量场景)。
// 域名条目命中后, 若 scope 同时含 IP/CIDR 条目, 不强制解析 IP 也在其中——
// 域名与 IP 是并列的授权表达(用户写域名即授权其当前解析结果)。
func MatchHost(entries []Entry, hostport string, resolved []net.IP) bool {
	host, port := splitHostPort(hostport)
	for _, e := range entries {
		if e.Port != "" && port != "" && e.Port != port {
			continue
		}
		switch {
		case e.IsCIDR:
			for _, ip := range resolved {
				if e.Net.Contains(ip) {
					return true
				}
			}
			// hostport 本身是 IP 字面量
			if ip := net.ParseIP(host); ip != nil && e.Net.Contains(ip) {
				return true
			}
		case e.IsIP:
			if host == e.Host {
				return true
			}
			// 域名解析结果命中授权 IP(用户可能给 IP, 目标用域名访问)
			for _, ip := range resolved {
				if ip.String() == e.Host {
					return true
				}
			}
		default: // 域名
			if host == e.Host || (e.MatchSub && strings.HasSuffix(host, "."+e.Host)) {
				return true
			}
		}
	}
	return false
}

// IsExternal 判断 scope 条目是否指向「外部目标」(公网 IP 或域名),
// 用于建任务时决定是否强制授权断言。内网靶场别名(mr-range 等无点主机名、
// 私网 IP/网段)不算外部。
func IsExternal(item string) bool {
	e, ok := parseOne(item)
	if !ok {
		return false
	}
	if e.IsCIDR {
		ip := e.Net.IP
		return !isPrivateIP(ip)
	}
	if e.IsIP {
		return !isPrivateIP(net.ParseIP(e.Host))
	}
	// 域名: 含点的都视为外部(内网靶场用无点别名如 mr-range)
	return strings.Contains(e.Host, ".") &&
		!strings.HasSuffix(e.Host, ".internal") &&
		!strings.HasSuffix(e.Host, ".local")
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil && n.Contains(ip) {
			return true
		}
	}
	// docker 内嵌 DNS 网段(127.0.0.11 已含)与容器网段常见范围
	return false
}

func splitHostPort(hostport string) (host, port string) {
	hostport = strings.ToLower(strings.TrimSpace(hostport))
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

// ParseEntryString 暴露单条解析(建任务校验用): 返回是否合法。
func ParseEntryString(s string) bool {
	_, ok := parseOne(s)
	return ok
}
