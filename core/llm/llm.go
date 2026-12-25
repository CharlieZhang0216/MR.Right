// Package llm: OpenAI 兼容 LLM Provider + 重试。当前单 provider;
// 池化/录制/计量装饰器链规划见 ADR-006。
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Config struct {
	BaseURL string // e.g. https://api.deepseek.com/v1
	APIKey  string
	Model   string
	// ReasoningEffort: 推理力度档位(如 "low")。空 = 不发送该字段(provider 默认)。
	// ★ 2026-11-30 实测: deepseek-v4-pro/flash 默认 effort=high, worker 级
	// 复杂提示词的 reasoning 可达 2 万+ 字符 —— 1200/6000 输出上限全部被
	// 思考吃光, content 为空(finish=length)。low 档把思考压到 ~1/3 且
	// 决策质量足够; 这是 provider 侧参数, 不认识它的网关会忽略, 无兼容风险。
	ReasoningEffort string
	// Format: 协议格式。""/"openai" = /chat/completions(缺省, 零回归);
	// "anthropic" = 原生 /v1/messages(#197, 见 anthropic.go)。
	Format string
}

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	// ★ cached_tokens(借鉴 ARTEX Recording): 命中 provider 缓存的 prompt
	// token 数(成本约常规 1/10)。无 details 归零 —— 不编造缓存命中。
	CachedTokens int `json:"cached_tokens"`
}

type Response struct {
	Text  string
	Usage Usage
	Model string
}

type Provider struct {
	cfg  Config
	http *http.Client
}

func New(cfg Config) *Provider {
	// ★ 控制面 LLM 调用直连 provider, 不读环境代理(与 runner/egress 同一原则):
	// 宿主 shell 或 ~/.docker/config.json proxies 注入的 127.0.0.1:7890 之类
	// 在容器/无代理环境下必然 connection refused。控制面出网本就与宿主权限
	// 等价(ADR-015c), 无需也不应经任何中间代理。
	return &Provider{cfg: cfg, http: &http.Client{
		// 180s: 长思考模型(deepseek-v4-pro)复杂提示词默认档实测 70s+,
		// 120s 会把慢而正常的响应误杀成瞬态错误触发无谓重试/熔断。
		// runner 侧 HTTP 超时 200s > 此值, 链路预算仍然收敛。
		Timeout:   180 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}}
}

type chatReq struct {
	Model           string    `json:"model"`
	Messages        []Message `json:"messages"`
	Temperature     float64   `json:"temperature"`
	MaxTokens       int       `json:"max_tokens,omitempty"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
}

type chatResp struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
	Model string `json:"model"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Complete 带退避重试(瞬态错误分类: 429/5xx/网络错误可重试, 4xx 直接失败)。
// 单 provider 入口保留给不经池的调用方; 池化路径见 Pool.Complete。
func (p *Provider) Complete(ctx context.Context, system string, msgs []Message, maxTokens int) (*Response, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*3) * time.Second):
			}
		}
		resp, kind, err := p.completeOnce(ctx, system, msgs, maxTokens)
		if kind == failureNone {
			return resp, nil
		}
		if kind != failureTransient {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("llm retries exhausted: %w", lastErr)
}

// completeOnce 发一次请求并给出**失败分类** —— 池据此决定重试/换家/熔断。
// 分类逻辑单一事实来源在 classifyStatus/classifyError, 池与单 provider 共用。
func (p *Provider) completeOnce(ctx context.Context, system string, msgs []Message, maxTokens int) (*Response, failureKind, error) {
	if err := ctx.Err(); err != nil {
		return nil, failureCanceled, err
	}
	// ★ #197: anthropic 原生协议分流; 缺省/openai 走既有路径(字节级不变)。
	if p.cfg.Format == "anthropic" {
		return p.completeAnthropic(ctx, system, msgs, maxTokens)
	}
	all := make([]Message, 0, len(msgs)+1)
	if system != "" {
		all = append(all, Message{Role: "system", Content: system})
	}
	all = append(all, msgs...)
	body, _ := json.Marshal(chatReq{Model: p.cfg.Model, Messages: all, Temperature: 0.3, MaxTokens: maxTokens, ReasoningEffort: p.cfg.ReasoningEffort})

	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(p.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, failureRequest, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.cfg.APIKey)
	resp, err := p.http.Do(req)
	if err != nil {
		kind := classifyError(err)
		return nil, kind, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	kind := classifyStatus(resp.StatusCode)
	if kind != failureNone {
		return nil, kind, fmt.Errorf("llm http %d: %s", resp.StatusCode, redactSecrets(truncate(string(raw), 300), p.cfg.APIKey))
	}
	var cr chatResp
	if err := json.Unmarshal(raw, &cr); err != nil {
		return nil, failureTransient, fmt.Errorf("llm bad json: %w", err)
	}
	if cr.Error != nil {
		// 200 里夹带 error 体: 有些网关这么干。按内容分类, 不一律当瞬态。
		return nil, classifyProviderError(cr.Error.Message),
			fmt.Errorf("llm error: %s", redactSecrets(cr.Error.Message, p.cfg.APIKey))
	}
	if len(cr.Choices) == 0 {
		return nil, failureTransient, fmt.Errorf("llm empty choices")
	}
	cached := cr.Usage.PromptTokensDetails.CachedTokens
	if cached < 0 {
		cached = 0
	}
	if cached > cr.Usage.PromptTokens {
		cached = cr.Usage.PromptTokens // 脏网关钳制: 缓存命中不可能超过 prompt 总量
	}
	return &Response{
		Text: cr.Choices[0].Message.Content,
		Usage: Usage{PromptTokens: cr.Usage.PromptTokens, CompletionTokens: cr.Usage.CompletionTokens,
			CachedTokens: cached},
		Model: cr.Model,
	}, failureNone, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ExtractJSON 从模型输出中提取第一个 JSON 对象(容忍 ```json 围栏与前后废话)。
func ExtractJSON(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "```"); i >= 0 {
		rest := s[i+3:]
		if j := strings.Index(rest, "\n"); j >= 0 {
			rest = rest[j+1:]
		}
		if k := strings.Index(rest, "```"); k >= 0 {
			s = strings.TrimSpace(rest[:k])
		} else {
			s = strings.TrimSpace(rest)
		}
	}
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return s[start:]
}
