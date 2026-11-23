package server

import "testing"

// ---------- ADR-015: 数据面代理凭据注入 ----------

func TestInjectSocksCred(t *testing.T) {
	cases := map[string]string{
		"socks5h://egress:1080":        "socks5h://task-1:tok@egress:1080",
		"socks5://egress:1080":         "socks5://task-1:tok@egress:1080",
		"socks5h://u:p@egress:1080":    "socks5h://u:p@egress:1080", // 已带凭据幂等
		"egress:1080":                  "egress:1080",               // 无 scheme 原样
	}
	for in, want := range cases {
		if got := injectSocksCred(in, "task-1:tok"); got != want {
			t.Errorf("injectSocksCred(%q) = %q, want %q", in, got, want)
		}
	}
}
// ---------- ADR-015: planner 派单预检与 egress 同语义 ----------

func TestTargetInScopeUnified(t *testing.T) {
	s := &Server{}
	sc := []string{"mr-range", "10.0.0.0/8", "shop.example.com:8443"}
	yes := []string{
		"mr-range", "http://mr-range/", "mr-range:3000",
		"10.1.2.3", "10.1.2.3:8080",
		"shop.example.com:8443", "https://shop.example.com:8443/api",
		"sub.shop.example.com:8443", // MatchSub 子域
	}
	for _, tg := range yes {
		if !s.targetInScope(tg, sc) {
			t.Errorf("应放行: %q", tg)
		}
	}
	no := []string{
		"", "evil-mr-range.com", // 旧 Contains 反向包含误放行, 现统一语义拒绝
		"mr-range.evil.com", "11.0.0.1",
		"shop.example.com:443", // 端口约束
		"other.example.com",
	}
	for _, tg := range no {
		if s.targetInScope(tg, sc) {
			t.Errorf("应拒绝: %q", tg)
		}
	}
}
