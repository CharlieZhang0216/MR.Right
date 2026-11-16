package scope

import (
	"net"
	"testing"
)

func ips(s ...string) []net.IP {
	out := make([]net.IP, 0, len(s))
	for _, x := range s {
		if ip := net.ParseIP(x); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func TestMatchHost(t *testing.T) {
	cases := []struct {
		name     string
		scope    []string
		hostport string
		resolved []net.IP
		want     bool
	}{
		// 内网靶场别名(现有行为不回归)
		{"alias exact", []string{"mr-range"}, "mr-range:8080", nil, true},
		{"alias wrong", []string{"mr-range"}, "mr-other:8080", nil, false},
		// IP 字面量
		{"ip exact", []string{"1.2.3.4"}, "1.2.3.4:443", nil, true},
		{"ip mismatch", []string{"1.2.3.4"}, "1.2.3.5:443", nil, false},
		// IP + 端口约束
		{"ip port ok", []string{"1.2.3.4:8080"}, "1.2.3.4:8080", nil, true},
		{"ip port bad", []string{"1.2.3.4:8080"}, "1.2.3.4:9090", nil, false},
		// CIDR
		{"cidr in", []string{"10.0.0.0/24"}, "10.0.0.7:80", ips("10.0.0.7"), true},
		{"cidr out", []string{"10.0.0.0/24"}, "10.0.1.7:80", ips("10.0.1.7"), false},
		// 域名
		{"domain exact", []string{"example.com"}, "example.com:443", nil, true},
		{"domain sub", []string{"example.com"}, "api.example.com:443", nil, true},
		{"domain notsub", []string{"example.com"}, "notexample.com:443", nil, false},
		{"domain leading dot", []string{".example.com"}, "example.com:80", nil, true},
		{"domain port constraint", []string{"example.com:8443"}, "example.com:443", nil, false},
		// 域名解析命中授权 IP
		{"domain resolves to authorized ip", []string{"93.184.216.34"}, "example.com:443", ips("93.184.216.34"), true},
		{"domain resolves elsewhere", []string{"93.184.216.34"}, "example.com:443", ips("8.8.8.8"), false},
		// 多条目并集
		{"union second matches", []string{"mr-range", "1.2.3.4"}, "1.2.3.4:80", nil, true},
		// 空 scope = 全拒(fail-closed)
		{"empty scope", []string{}, "anything:80", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MatchHost(Parse(c.scope), c.hostport, c.resolved)
			if got != c.want {
				t.Errorf("MatchHost(%v, %q) = %v, want %v", c.scope, c.hostport, got, c.want)
			}
		})
	}
}

func TestIsExternal(t *testing.T) {
	cases := []struct {
		item string
		want bool
	}{
		{"mr-range", false},          // 容器别名
		{"10.0.0.5", false},          // 私网
		{"192.168.1.1:8080", false},  // 私网带端口
		{"172.16.5.4", false},        // 私网
		{"127.0.0.1", false},         // 环回
		{"169.254.1.1", false},       // link-local
		{"10.0.0.0/24", false},       // 私网网段
		{"mr-range.internal", false}, // 内部域
		{"host.local", false},        // mDNS
		{"1.2.3.4", true},            // 公网 IP
		{"93.184.216.34:443", true},  // 公网 IP 带端口
		{"8.8.8.0/24", true},         // 公网网段
		{"example.com", true},        // 域名
		{"api.example.com:8443", true},
		{"2400:3200::1", true}, // 公网 IPv6
		{"::1", false},         // IPv6 环回
	}
	for _, c := range cases {
		t.Run(c.item, func(t *testing.T) {
			if got := IsExternal(c.item); got != c.want {
				t.Errorf("IsExternal(%q) = %v, want %v", c.item, got, c.want)
			}
		})
	}
}

func TestParseEntryString(t *testing.T) {
	valid := []string{"mr-range", "example.com", "1.2.3.4", "1.2.3.4:80", "10.0.0.0/24", "[::1]:443", "::1"}
	for _, s := range valid {
		if !ParseEntryString(s) {
			t.Errorf("ParseEntryString(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "   "} {
		if ParseEntryString(s) {
			t.Errorf("ParseEntryString(%q) = true, want false", s)
		}
	}
}
