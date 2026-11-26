package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ★ P2-7: 六渠道消息渲染。
//
// 两条必须做对的事:
//  1. **出口转义**。漏洞标题/证据里天然含 `*` `_` `[` `|` `<` 等字符(路径、
//     payload、正则)。不转义的话轻则消息排版错乱, 重则在支持 HTML 的渠道里
//     被当成标签解析。转义必须在**出口**做, 不能污染库里的原始事实。
//  2. **每家协议不同**。Slack/Discord 用 mrkdwn/Markdown, 企微/钉钉用 markdown
//     子集, 飞书用 post 富文本, 通用 webhook 给结构化 JSON。用一套文本硬发
//     六家会导致部分渠道直接 400。

// notifyEvent 是一条待推送事实(与库里的 notify_events 对应)。
type notifyEvent struct {
	ID       int64
	TaskID   string
	Kind     string
	Severity string
	Title    string
	Body     string
}

// escapeMarkdown 转义通用 Markdown 控制字符。
func escapeMarkdown(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|', '~', '>':
			sb.WriteByte('\\')
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// escapeSlack 按 Slack 要求转义 & < > (顺序重要: & 必须先换)。
func escapeSlack(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// escapeHTMLText 用于飞书 post 的 text 节点与钉钉 markdown 里的尖括号。
func escapeHTMLText(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

func severityEmoji(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "🔴"
	case "high":
		return "🟠"
	case "medium":
		return "🟡"
	case "low":
		return "🔵"
	}
	return "⚪"
}

// notifyHeadline 是各渠道共用的一行摘要(未转义, 由各出口自行转义)。
func notifyHeadline(e notifyEvent) string {
	if e.Severity != "" {
		return fmt.Sprintf("%s [%s] %s", severityEmoji(e.Severity), strings.ToUpper(e.Severity), e.Title)
	}
	return e.Title
}

// renderNotification 产出各渠道的请求体。kind 决定协议形态。
func renderNotification(kind string, e notifyEvent) ([]byte, string, error) {
	headline := notifyHeadline(e)
	body := e.Body
	switch kind {
	case "slack":
		text := escapeSlack(headline)
		if body != "" {
			text += "\n" + escapeSlack(body)
		}
		if e.TaskID != "" {
			text += "\n" + escapeSlack("task: "+e.TaskID)
		}
		b, err := json.Marshal(map[string]any{"text": text})
		return b, "application/json", err

	case "discord":
		content := escapeMarkdown(headline)
		if body != "" {
			content += "\n" + escapeMarkdown(body)
		}
		// Discord 单条上限 2000 字符, 超了直接 400。
		if len(content) > 1900 {
			content = content[:1900] + "…(truncated)"
		}
		b, err := json.Marshal(map[string]any{"content": content})
		return b, "application/json", err

	case "wecom":
		text := escapeMarkdown(headline)
		if body != "" {
			text += "\n" + escapeMarkdown(body)
		}
		b, err := json.Marshal(map[string]any{
			"msgtype": "markdown", "markdown": map[string]any{"content": text}})
		return b, "application/json", err

	case "dingtalk":
		text := "### " + escapeMarkdown(headline)
		if body != "" {
			text += "\n\n" + escapeMarkdown(body)
		}
		b, err := json.Marshal(map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"title": escapeHTMLText(headline), "text": text}})
		return b, "application/json", err

	case "feishu":
		// 飞书 post 富文本: text 节点按纯文本处理, 但仍需转义尖括号防标签解析。
		lines := [][]map[string]string{
			{{"tag": "text", "text": escapeHTMLText(headline)}},
		}
		if body != "" {
			lines = append(lines, []map[string]string{{"tag": "text", "text": escapeHTMLText(body)}})
		}
		b, err := json.Marshal(map[string]any{
			"msg_type": "post",
			"content": map[string]any{
				"post": map[string]any{
					"zh_cn": map[string]any{"title": escapeHTMLText(e.Title), "content": lines}}}})
		return b, "application/json", err

	case "webhook":
		// 通用 webhook: 给结构化 JSON, 让接收方自己决定怎么渲染。
		// 这里**不做 markdown 转义** —— 结构化字段的值是数据, 不是 markup。
		b, err := json.Marshal(map[string]any{
			"event_id": e.ID, "task_id": e.TaskID, "kind": e.Kind,
			"severity": e.Severity, "title": e.Title, "body": e.Body,
			"ts": time.Now().UTC().Format(time.RFC3339),
		})
		return b, "application/json", err
	}
	return nil, "", fmt.Errorf("unsupported channel kind %q", kind)
}

// dingtalkSignedURL 给钉钉加签(配置了 secret 时必需)。
func dingtalkSignedURL(raw, secret string, now time.Time) (string, error) {
	if secret == "" {
		return raw, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// feishuSignedBody 给飞书加签(配置了 secret 时必需): 签名进 body 而非 URL。
func feishuSignedBody(body []byte, secret string, now time.Time) ([]byte, error) {
	if secret == "" {
		return body, nil
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(ts+"\n"+secret))
	// 飞书规范: 以 "timestamp\nsecret" 为 key, 对空串做 HMAC。
	mac.Write(nil)
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	m["timestamp"] = ts
	m["sign"] = sign
	return json.Marshal(m)
}

// severityAtLeast 判断事件严重度是否达到渠道订阅门槛。
// 非漏洞事件(无 severity)一律放行 —— 任务完成/失败与严重度无关。
func severityAtLeast(sev, min string) bool {
	if sev == "" {
		return true
	}
	rank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	s, ok := rank[strings.ToLower(sev)]
	if !ok {
		s = 0 // 未知严重度保守当 info
	}
	m, ok := rank[strings.ToLower(min)]
	if !ok {
		m = 1 // 未知门槛保守当 low
	}
	return s >= m
}
