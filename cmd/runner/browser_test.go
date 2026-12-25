package main

// browser_test.go —— headless browser 动作契约 (#196, 借鉴 ARTEX browser 工具)。
// 安全边界(先红后绿):
//  1. browser 动作必须走与 bash 完全相同的 execGuarded 闸门(precheck→审批→执行),
//     不得新增绕过路径 —— 契约锁 runBrowser 的 cmd 构造与 workerSystem 工具说明;
//  2. 目标 URL 必须过 http/https 校验(拒绝 file:// / javascript: / data: 等本地面);
//  3. 截图存证: 工具输出的截图文件经控制面 artifact API 持久化(沙箱 --rm 后即焚,
//     只留 workDir 路径等于没存), 并以 kind=screenshot 资产回喂 planner;
//  4. 通用性: 零靶机词汇, 任何 web 目标可用。

import (
	"os/exec"
	"strings"
	"testing"
)

// BR-01: browser 动作的字段解析。
func TestParseBrowserAction(t *testing.T) {
	a := parseAction(`{"action":"browser","url":"http://shop.test:8080/admin","wait":3,"screenshot":true,"thought":"check hidden admin panel"}`)
	if a.Action != "browser" {
		t.Fatalf("action = %q, want browser", a.Action)
	}
	if a.URL != "http://shop.test:8080/admin" || a.Wait != 3 || !a.Screenshot {
		t.Fatalf("browser fields wrong: %+v", a)
	}
	// 缺省: wait=0 → 工具默认; screenshot 缺省 false。
	b := parseAction(`{"action":"browser","url":"http://x.test/"}`)
	if b.Action != "browser" || b.URL != "http://x.test/" || b.Wait != 0 || b.Screenshot {
		t.Fatalf("defaults wrong: %+v", b)
	}
}

// BR-02: URL 校验 —— 只允许 http/https 远程面, 拒绝本地文件与伪协议。
func TestBrowserURLValidation(t *testing.T) {
	for _, ok := range []string{"http://shop.test:8080/", "https://app.test/login?a=1", "http://10.0.0.5:3000/admin"} {
		if err := validateBrowserURL(ok); err != nil {
			t.Errorf("valid url rejected: %s (%v)", ok, err)
		}
	}
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "data:text/html,x", "ftp://x.test/", "chrome://settings", "about:blank", "http://", "not a url"} {
		if err := validateBrowserURL(bad); err == nil {
			t.Errorf("invalid url accepted: %q", bad)
		}
	}
}

// BR-03: browser 命令构造 —— 内置工具 + shell 安全引用(引号注入不得逃逸)。
func TestBrowserCommandConstruction(t *testing.T) {
	cmd := browserCommand("http://shop.test:8080/admin", 3, true)
	if !strings.HasPrefix(cmd, "browser-probe ") {
		t.Fatalf("must invoke the built-in tool, got %q", cmd)
	}
	if !strings.Contains(cmd, "--url ") || !strings.Contains(cmd, "--wait 3") || !strings.Contains(cmd, "--screenshot") {
		t.Fatalf("flags missing: %q", cmd)
	}
	// shell 注入: 单引号必须被 POSIX 转义('\''), 否则攻击者闭合参数位注入命令。
	// 注意: 正确转义后的命令仍"包含"原始子串(转义序列内嵌其中), 子串检查无效;
	// 真正的判据是转义序列存在 + 真实 shell 解析后 URL 仍是单一参数(见下)。
	evil := browserCommand(`http://x.test/'; rm -rf /tmp; echo '`, 0, false)
	if !strings.Contains(evil, `'\''`) {
		t.Fatalf("expected POSIX single-quote escaping: %q", evil)
	}
	// 双引号变体: 包裹后双引号是字面量, 不得出现在参数位之外。
	evil2 := browserCommand(`http://x.test/"; rm -rf /tmp; echo "`, 0, false)
	if !strings.HasPrefix(evil2, "browser-probe --url '") {
		t.Fatalf("url must be single-quote wrapped: %q", evil2)
	}
	// 终极判据: 交给真实 shell 解析(set -- 只做词法分析不执行), 恶意 URL
	// 必须仍是单一参数 —— 分号/rm 不得成为独立命令词。
	malicious := `http://x.test/'; rm -rf /tmp; echo '`
	cmd = browserCommand(malicious, 0, false)
	out, err := exec.Command("bash", "-c", `set -- `+cmd+`; printf '%s\n' "$3"`).Output()
	if err != nil {
		t.Fatalf("shell parse failed: %v", err)
	}
	if got := strings.TrimRight(string(out), "\n"); got != malicious {
		t.Fatalf("shell parsed url = %q, want the exact literal %q (injection escaped the argument)", got, malicious)
	}
	// 不截图时不带 --screenshot(省资源)。
	plain := browserCommand("http://x.test/", 0, false)
	if strings.Contains(plain, "--screenshot") {
		t.Fatalf("screenshot flag must be opt-in: %q", plain)
	}
}

// BR-04: workerSystem 必须把 browser 动作教给模型, 且声明审批/留痕边界。
func TestWorkerSystemDocumentsBrowser(t *testing.T) {
	if !strings.Contains(workerSystem, `"action":"browser"`) {
		t.Fatal("workerSystem must document the browser action JSON shape")
	}
	if !strings.Contains(workerSystem, "browser-probe") {
		t.Fatal("workerSystem must name the built-in browser tool")
	}
	// 边界声明: JS 渲染面 + 走同一 egress + 同一审批闸门。
	for _, want := range []string{"JavaScript", "egress", "approval"} {
		if !strings.Contains(workerSystem, want) {
			t.Errorf("workerSystem browser section must mention %q", want)
		}
	}
}

// BR-05: 截图存证解析 —— 工具输出 JSON 里的 screenshot 路径提取。
func TestParseBrowserScreenshot(t *testing.T) {
	out := "status=200 url=http://x.test/\n{\"url\":\"http://x.test/\",\"status\":200,\"screenshot\":\"/tmp/mrr-work/i-1/shot-1.png\",\"links\":[\"/api/admin\"]}"
	if got := parseBrowserScreenshot(out); got != "/tmp/mrr-work/i-1/shot-1.png" {
		t.Fatalf("screenshot path = %q", got)
	}
	if got := parseBrowserScreenshot("status=200\nno json here"); got != "" {
		t.Fatalf("no screenshot must yield empty, got %q", got)
	}
	if got := parseBrowserScreenshot(`{"screenshot":""}`); got != "" {
		t.Fatalf("empty screenshot must yield empty, got %q", got)
	}
}