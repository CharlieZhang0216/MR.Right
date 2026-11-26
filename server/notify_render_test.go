package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// flattenText 把嵌套结构里的字符串拼起来, 便于按"接收方看到的值"断言。
func flattenText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var sb strings.Builder
		for _, i := range x {
			sb.WriteString(flattenText(i))
		}
		return sb.String()
	case map[string]any:
		var sb strings.Builder
		for _, i := range x {
			sb.WriteString(flattenText(i))
		}
		return sb.String()
	}
	return ""
}

// ★ P2-7: 六渠道渲染契约。
// 漏洞标题天然含 markdown 控制字符(路径里的 * _ [] |), 不转义会排版错乱,
// 在支持 HTML 的渠道里还可能被当标签解析。转义必须在**出口**做。
func TestRenderNotificationCoversAllSixChannels(t *testing.T) {
	e := notifyEvent{ID: 7, TaskID: "t-1", Kind: "finding", Severity: "high",
		Title: "IDOR on /api/orders/{id}", Body: "read another tenant's order"}
	for _, kind := range []string{"slack", "wecom", "feishu", "dingtalk", "discord", "webhook"} {
		b, ct, err := renderNotification(kind, e)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if ct != "application/json" {
			t.Errorf("%s: content type must be JSON, got %q", kind, ct)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s produced invalid JSON: %v", kind, err)
		}
		if len(m) == 0 {
			t.Errorf("%s produced an empty payload", kind)
		}
	}
	if _, _, err := renderNotification("telegram", e); err == nil {
		t.Error("unsupported channel must error, not silently send nothing")
	}
}

// 各渠道协议字段必须对 —— 用一套文本硬发六家会被部分渠道直接 400。
func TestRenderNotificationUsesEachVendorSchema(t *testing.T) {
	e := notifyEvent{Kind: "finding", Severity: "critical", Title: "x", Body: "y"}
	get := func(kind string) map[string]any {
		b, _, err := renderNotification(kind, e)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	if _, ok := get("slack")["text"]; !ok {
		t.Error("slack needs a text field")
	}
	if _, ok := get("discord")["content"]; !ok {
		t.Error("discord needs a content field")
	}
	for _, kind := range []string{"wecom", "dingtalk"} {
		m := get(kind)
		if m["msgtype"] != "markdown" {
			t.Errorf("%s must declare msgtype=markdown, got %#v", kind, m)
		}
		if _, ok := m["markdown"].(map[string]any); !ok {
			t.Errorf("%s must nest a markdown object", kind)
		}
	}
	fs := get("feishu")
	if fs["msg_type"] != "post" {
		t.Errorf("feishu must use post rich text, got %#v", fs["msg_type"])
	}
	wh := get("webhook")
	for _, k := range []string{"kind", "severity", "title", "body", "task_id"} {
		if _, ok := wh[k]; !ok {
			t.Errorf("generic webhook must carry structured field %q", k)
		}
	}
}

// 出口转义: markdown 渠道必须转义控制字符, 通用 webhook 保持原始数据。
func TestRenderEscapesMarkdownButNotStructuredData(t *testing.T) {
	e := notifyEvent{Kind: "finding", Severity: "high",
		Title: "path *bold* _under_ [link](x) | pipe", Body: "`code` and <tag>"}
	for _, kind := range []string{"wecom", "dingtalk", "discord"} {
		b, _, err := renderNotification(kind, e)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, `\*`) {
			t.Errorf("%s must escape asterisks, got %s", kind, s)
		}
		if !strings.Contains(s, `\_`) {
			t.Errorf("%s must escape underscores, got %s", kind, s)
		}
	}
	// Slack 用 & < > 转义体系。★ 断言必须看**解析后的值**:
	// json.Marshal 默认把 & 转成 \u0026, 接收方解出来才是 &lt; —— 看原始
	// 字节会误判成"没转义"。
	b, _, _ := renderNotification("slack", e)
	var sm map[string]any
	_ = json.Unmarshal(b, &sm)
	if !strings.Contains(sm["text"].(string), "&lt;tag&gt;") {
		t.Errorf("slack must escape angle brackets, got %#v", sm["text"])
	}
	if strings.Contains(sm["text"].(string), "<tag>") {
		t.Errorf("slack must not leave raw angle brackets, got %#v", sm["text"])
	}
	// 飞书 text 节点同样不得留裸尖括号(同样按解析后的值判定)。
	b, _, _ = renderNotification("feishu", e)
	var fm map[string]any
	_ = json.Unmarshal(b, &fm)
	if strings.Contains(flattenText(fm), "<tag>") {
		t.Errorf("feishu must escape angle brackets, got %s", b)
	}
	if !strings.Contains(flattenText(fm), "&lt;tag&gt;") {
		t.Errorf("feishu escaping missing, got %s", b)
	}
	// ★ 通用 webhook 是结构化数据, 不得被转义污染 —— 接收方要拿原始值。
	b, _, _ = renderNotification("webhook", e)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["title"] != e.Title {
		t.Errorf("structured webhook must keep the raw title, got %#v", m["title"])
	}
}

// Discord 2000 字符上限: 超了直接 400, 必须截断且标注。
func TestDiscordMessageIsCappedAndMarked(t *testing.T) {
	e := notifyEvent{Kind: "finding", Title: "x", Body: strings.Repeat("a", 5000)}
	b, _, err := renderNotification("discord", e)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	content := m["content"].(string)
	if len(content) > 2000 {
		t.Errorf("discord content must stay under the API limit, got %d", len(content))
	}
	if !strings.Contains(content, "truncated") {
		t.Error("truncation must be explicit, not silent")
	}
}

// 严重度门槛: 非漏洞事件不受门槛限制。
func TestSeverityThresholdFiltersFindingsOnly(t *testing.T) {
	cases := []struct {
		sev, min string
		want     bool
	}{
		{"critical", "high", true}, {"high", "high", true},
		{"medium", "high", false}, {"low", "high", false},
		{"info", "low", false}, {"low", "low", true},
		{"", "critical", true},  // 任务完成/失败与严重度无关
		{"bogus", "low", false}, // 未知严重度保守当 info
		{"high", "bogus", true}, // 未知门槛保守当 low
	}
	for _, c := range cases {
		if got := severityAtLeast(c.sev, c.min); got != c.want {
			t.Errorf("severityAtLeast(%q,%q)=%v, want %v", c.sev, c.min, got, c.want)
		}
	}
}

// 加签: 配了 secret 就必须带签名, 没配则原样。
func TestVendorSigningIsAppliedOnlyWhenConfigured(t *testing.T) {
	raw := "https://oapi.dingtalk.com/robot/send?access_token=tok"
	now := time.Unix(1700000000, 0)
	signed, err := dingtalkSignedURL(raw, "SECsecret", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed, "timestamp=") || !strings.Contains(signed, "sign=") {
		t.Errorf("dingtalk signing must add timestamp and sign, got %s", signed)
	}
	plain, _ := dingtalkSignedURL(raw, "", now)
	if plain != raw {
		t.Errorf("no secret means no signing, got %s", plain)
	}
	// 同一时刻签名必须稳定(可复算), 不同 secret 必须不同。
	again, _ := dingtalkSignedURL(raw, "SECsecret", now)
	if again != signed {
		t.Error("signing must be deterministic for the same timestamp")
	}
	other, _ := dingtalkSignedURL(raw, "SECdifferent", now)
	if other == signed {
		t.Error("different secrets must produce different signatures")
	}

	body, _, _ := renderNotification("feishu", notifyEvent{Title: "x"})
	sb, err := feishuSignedBody(body, "fssecret", now)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(sb, &m)
	if m["sign"] == nil || m["timestamp"] == nil {
		t.Errorf("feishu signing must inject sign and timestamp into the body, got %#v", m)
	}
	ub, _ := feishuSignedBody(body, "", now)
	var um map[string]any
	_ = json.Unmarshal(ub, &um)
	if um["sign"] != nil {
		t.Error("no secret means no feishu signature")
	}
}
