package llm

// anthropic.go —— Anthropic 原生 Messages 协议 (#197)。
//
// 为什么: OpenAI 兼容网关转发 Anthropic 会丢原生字段(缓存/思考),
// 且部分部署只有原生端点。Config.Format="anthropic" 时走 /v1/messages:
//   - system 是顶层参数, 不是 message role;
//   - 鉴权 x-api-key + anthropic-version 头;
//   - usage 字段名 input_tokens/output_tokens, cache_read 单列计入
//     CachedTokens(计费约 1/10); cache_creation 是写入(1.25x)不混入命中;
//   - 失败分类与 OpenAI 路径共用 classifyStatus/classifyError ——
//     池熔断/failover 行为一致, 混链可用。
//
// 零回归: Format 缺省/"openai" 走既有 /chat/completions, 字节级不变。
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const anthropicVersion = "2023-06-01"

type anthropicReq struct {
	Model     string    `json:"model"`
	System    string    `json:"system,omitempty"`
	Messages  []Message `json:"messages"`
	MaxTokens int       `json:"max_tokens"`
	// Temperature 与 OpenAI 路径同值(0.3), 决策稳定性一致。
	Temperature float64 `json:"temperature,omitempty"`
}

type anthropicResp struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens             int `json:"input_tokens"`
		OutputTokens            int `json:"output_tokens"`
		CacheReadInputTokens    int `json:"cache_read_input_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	} `json:"usage"`
	Model string `json:"model"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// anthropicEndpoint: base_url 已含 /v1 时不重复拼接。
func anthropicEndpoint(baseURL string) string {
	b := strings.TrimRight(baseURL, "/")
	if strings.HasSuffix(b, "/v1") {
		return b + "/messages"
	}
	return b + "/v1/messages"
}

// completeAnthropic: 单次原生请求, 失败分类与 OpenAI 共用。
func (p *Provider) completeAnthropic(ctx context.Context, system string, msgs []Message, maxTokens int) (*Response, failureKind, error) {
	if maxTokens <= 0 {
		maxTokens = 4000 // anthropic 必填; 与 internalLLM 默认预算同口径
	}
	body, _ := json.Marshal(anthropicReq{
		Model: p.cfg.Model, System: system, Messages: msgs,
		MaxTokens: maxTokens, Temperature: 0.3,
	})
	req, err := http.NewRequestWithContext(ctx, "POST", anthropicEndpoint(p.cfg.BaseURL), bytes.NewReader(body))
	if err != nil {
		return nil, failureRequest, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", p.cfg.APIKey)
	req.Header.Set("anthropic-version", anthropicVersion)
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, classifyError(err), err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	kind := classifyStatus(resp.StatusCode)
	if kind != failureNone {
		return nil, kind, fmt.Errorf("llm http %d: %s", resp.StatusCode, redactSecrets(truncate(string(raw), 300), p.cfg.APIKey))
	}
	var ar anthropicResp
	if err := json.Unmarshal(raw, &ar); err != nil {
		return nil, failureTransient, fmt.Errorf("llm bad json: %w", err)
	}
	if ar.Error != nil {
		return nil, classifyProviderError(ar.Error.Message),
			fmt.Errorf("llm error: %s", redactSecrets(ar.Error.Message, p.cfg.APIKey))
	}
	// 只取 text block; thinking/tool_use 等非文本块不混入决策文本。
	var texts []string
	for _, c := range ar.Content {
		if c.Type == "text" && c.Text != "" {
			texts = append(texts, c.Text)
		}
	}
	if len(texts) == 0 {
		return nil, failureTransient, fmt.Errorf("llm empty content")
	}
	cached := ar.Usage.CacheReadInputTokens
	if cached < 0 {
		cached = 0
	}
	// 钳制: 缓存读命中不可能超过输入总量(脏网关防御, 与 OpenAI 同口径)。
	totalIn := ar.Usage.InputTokens + ar.Usage.CacheReadInputTokens + ar.Usage.CacheCreationInputTokens
	if cached > totalIn {
		cached = totalIn
	}
	return &Response{
		Text: strings.Join(texts, "\n"),
		Usage: Usage{
			PromptTokens:     ar.Usage.InputTokens,
			CompletionTokens: ar.Usage.OutputTokens,
			CachedTokens:     cached,
		},
		Model: ar.Model,
	}, failureNone, nil
}