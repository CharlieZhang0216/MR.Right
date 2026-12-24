package main

// proxy_identity_test.go —— 每意图代理身份契约。
// 真实任务观察(ea01534a): 双 worker 并行时 egress 只见 taskID,
// 服务端时间窗归属把全部流量记给一个意图。修复: runner 给每个意图的
// bash 子进程注入 "taskID.intentID:token" 代理身份(HTTP/SOCKS/proxychains),
// egress 认证后把 intent 随留痕上报, 服务端显式归属。

import (
	"os"
	"strings"
	"testing"
)

func TestIntentProxyEnv(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"HTTP_PROXY=http://task-1:tok@egress:8791",
		"http_proxy=http://task-1:tok@egress:8791",
		"HTTPS_PROXY=http://task-1:tok@egress:8791",
		"https_proxy=http://task-1:tok@egress:8791",
		"ALL_PROXY=socks5h://task-1:tok@egress:1080",
		"all_proxy=socks5h://task-1:tok@egress:1080",
		"MRRIGHT_SOCKS=socks5h://task-1:tok@egress:1080",
		"MRRIGHT_PROXY_USER=task-1",
		"MRRIGHT_PROXY_PASS=tok",
		"MRRIGHT_TASK_ID=task-1",
		"PROXYCHAINS_CONF_FILE=/tmp/proxychains.conf",
	}
	env := intentProxyEnv(base, "task-1", "intent-9", "/tmp/mrr-work/intent-9/proxychains.conf")
	get := func(k string) string {
		for _, e := range env {
			if strings.HasPrefix(e, k+"=") {
				return strings.TrimPrefix(e, k+"=")
			}
		}
		return ""
	}
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if got := get(k); got != "http://task-1.intent-9:tok@egress:8791" {
			t.Errorf("%s = %q, want intent-scoped identity", k, got)
		}
	}
	for _, k := range []string{"ALL_PROXY", "all_proxy", "MRRIGHT_SOCKS"} {
		if got := get(k); got != "socks5h://task-1.intent-9:tok@egress:1080" {
			t.Errorf("%s = %q, want intent-scoped identity", k, got)
		}
	}
	if got := get("MRRIGHT_PROXY_USER"); got != "task-1.intent-9" {
		t.Errorf("MRRIGHT_PROXY_USER = %q", got)
	}
	if got := get("PROXYCHAINS_CONF_FILE"); got != "/tmp/mrr-work/intent-9/proxychains.conf" {
		t.Errorf("PROXYCHAINS_CONF_FILE = %q", got)
	}
	// 无关变量原样保留; 不重复注入
	if get("PATH") != "/usr/bin" || get("MRRIGHT_TASK_ID") != "task-1" {
		t.Error("unrelated env must be preserved")
	}
	count := 0
	for _, e := range env {
		if strings.HasPrefix(e, "HTTP_PROXY=") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("HTTP_PROXY duplicated %d times", count)
	}
	// 空 intent(建模等无意图场景): 原样返回, 不产生 "task." 噪声
	same := intentProxyEnv(base, "task-1", "", "")
	for i := range base {
		if same[i] != base[i] {
			t.Fatalf("empty intent must not rewrite env: %q -> %q", base[i], same[i])
		}
	}
}

func TestWriteIntentProxychains(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/proxychains.conf"
	if err := writeIntentProxychains(path, "172.18.0.5", "1080", "task-1.intent-9", "tok"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b)
	if !strings.Contains(conf, "socks5 172.18.0.5 1080 task-1.intent-9 tok") {
		t.Fatalf("proxychains conf must carry intent identity:\n%s", conf)
	}
	if !strings.Contains(conf, "strict_chain") {
		t.Fatal("proxychains conf must keep strict_chain")
	}
}