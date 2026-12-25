package main

// browser.go —— headless browser 动作 (#196, 借鉴 ARTEX browser 工具)。
//
// 为什么需要: curl/enum-endpoints 只能看到服务端返回的静态 HTML; SPA/前端
// 渲染的路由、JS 动态注入的 DOM、登录后才出现的页面, 静态抓取永远发现不了。
// browser-probe(沙箱内置 chromium headless)补上这块: 真实渲染 → 抽 DOM/
// 链接/API 路由 → 截图存证。
//
// 安全边界(与 bash 完全同权, 零新增绕过路径):
//   - 命令仍走 execGuarded: precheck(guard) → deny 拦 / approve 等人工 / allow 执行;
//   - 出网仍经 HTTP_PROXY(egress scope ACL + 留痕), chromium 不直连;
//   - URL 只允许 http/https 远程面(拒绝 file:// / javascript: / data: 本地面);
//   - 截图经控制面 artifact API 持久化(沙箱 --rm 即焚, workDir 路径不等于存证),
//     并以 kind=screenshot 资产回喂 planner/报告。
import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// validateBrowserURL: 只允许 http/https 且 host 非空。本地面(file/data/
// javascript/chrome/about)一律拒绝 —— 浏览器不是读沙箱本地文件的后门。
func validateBrowserURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("browser only supports http/https urls, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("url has no host")
	}
	return nil
}

// shellQuote: POSIX 单引号安全引用(内部单引号转义为 '\'')。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// browserCommand: 构造内置工具命令。URL 经 shellQuote, 引号/分隔符注入
// 无法逃逸出参数位。wait 钳制到 [0,30](工具侧同样钳制, 双保险)。
func browserCommand(rawURL string, wait int, screenshot bool) string {
	if wait < 0 {
		wait = 0
	}
	if wait > 30 {
		wait = 30
	}
	cmd := "browser-probe --url " + shellQuote(rawURL) + fmt.Sprintf(" --wait %d", wait)
	if screenshot {
		cmd += " --screenshot"
	}
	return cmd
}

// parseBrowserScreenshot: 从工具输出提取截图路径。工具最后一行是 JSON
// 汇总(含 screenshot 字段); 解析失败/无截图返回空串(诚实降级, 不猜路径)。
func parseBrowserScreenshot(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m struct {
			Screenshot string `json:"screenshot"`
		}
		if json.Unmarshal([]byte(line), &m) == nil && m.Screenshot != "" {
			return m.Screenshot
		}
	}
	return ""
}

// runBrowser: browser 动作入口。与 bash 同一 execGuarded 闸门;
// 成功后把截图上传控制面持久化, 并登记 kind=screenshot 资产。
func (c *Client) runBrowser(intentID string, a action) guardOutcome {
	if err := validateBrowserURL(a.URL); err != nil {
		return guardOutcome{Output: "invalid browser url: " + err.Error(), ExitCode: 2, Blocked: false}
	}
	cmd := browserCommand(a.URL, a.Wait, a.Screenshot)
	g := c.execGuarded(intentID, cmd)
	if g.Blocked || !a.Screenshot {
		return g
	}
	if shot := parseBrowserScreenshot(g.Output); shot != "" {
		c.persistScreenshot(intentID, a.URL, shot)
	}
	return g
}

// persistScreenshot: 截图上传控制面(artifact API)→ 登记 screenshot 资产。
// 上传失败诚实降级: 只登记 note 说明截图未能持久化, 不伪造"已存证"。
func (c *Client) persistScreenshot(intentID, pageURL, shotPath string) {
	data, err := os.ReadFile(shotPath)
	if err != nil || len(data) == 0 {
		return
	}
	// 2MB 上限: 截图是证据不是相册; 超限不上传(工具侧已压缩, 双保险)。
	if len(data) > 2<<20 {
		return
	}
	rb, code, err := c.post("/api/internal/artifact", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID,
		"kind": "screenshot", "name": filepath.Base(shotPath),
		"content_type": "image/png", "data_b64": base64.StdEncoding.EncodeToString(data),
		"meta": map[string]any{"url": pageURL},
	})
	if err != nil || code != 200 {
		c.step(intentID, "observation", map[string]any{
			"msg": "screenshot not persisted (upload failed)", "path": shotPath,
		})
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rb, &out)
	if out.ID == "" {
		return
	}
	// 资产回喂: value=artifact id(前端据此取图), meta 带页面 URL 供溯源。
	c.post("/api/internal/writeback", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID,
		"assets": []assetWB{{Kind: "screenshot", Value: out.ID,
			Meta: fmt.Sprintf(`{"url":%q,"artifact":true}`, pageURL)}},
	})
	c.step(intentID, "observation", map[string]any{
		"msg": "screenshot persisted", "artifact_id": out.ID, "url": pageURL,
	})
}