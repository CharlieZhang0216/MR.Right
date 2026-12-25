package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ★ P2-6: 多模型池 + 熔断。
//
// 单 provider 的问题不是"没有备份", 而是**把两类完全不同的失败混成一类**:
//   - 401/402/403/404: 密钥失效、余额耗尽、模型不存在 —— 重试一万次也不会好;
//   - 429/5xx/网络抖动: 瞬态, 退避重试或换一家往往立刻可用。
//
// 混同的代价是双向的: 对硬失败做退避重试 = 白等几十秒后仍然失败; 对瞬态抖动
// 首触即拉黑 = 一次网络波动就把整池打死。池按类别分流, 并对**请求自身错误**
// (400/413/422) 单独处理: 换模型也没用, 直接失败且不熔断。
//
// 另一条硬边界: ctx 取消/超时立刻返回, **不切换**。用户主动停掉的任务不该被
// 池"救活"继续烧钱。

// failureKind 是失败分类(池的分流依据)。
type failureKind int

const (
	failureNone      failureKind = iota // 成功
	failureTransient                    // 429/5xx/网络: 可重试, 可换家
	failureFatal                        // 401/402/403/404: 重试无意义, 首触熔断
	failureRequest                      // 400/413/422: 请求本身有问题, 换家无用且不熔断
	failureCanceled                     // ctx 取消/超时: 立刻返回, 不切换
)

func (k failureKind) String() string {
	switch k {
	case failureNone:
		return "none"
	case failureTransient:
		return "transient"
	case failureFatal:
		return "fatal"
	case failureRequest:
		return "request"
	case failureCanceled:
		return "canceled"
	}
	return "unknown"
}

// classifyStatus 把 HTTP 状态码映射成失败类别。
// 未知 4xx 保守归入 request(不熔断) —— 宁可少切一次, 也不因未识别的码把池打死。
func classifyStatus(code int) failureKind {
	switch {
	case code >= 200 && code < 300:
		return failureNone
	case code == 401 || code == 402 || code == 403 || code == 404:
		return failureFatal
	case code == 429 || code >= 500:
		return failureTransient
	case code >= 400 && code < 500:
		return failureRequest
	}
	// 1xx/3xx 走到这里说明 provider 行为异常, 当瞬态处理。
	return failureTransient
}

// classifyError 把传输层错误分类。ctx 错误优先 —— 它不是 provider 的锅。
func classifyError(err error) failureKind {
	if err == nil {
		return failureNone
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return failureCanceled
	}
	return failureTransient
}

// classifyProviderError 处理"HTTP 200 但正文是 error"的网关行为。
// 按关键词识别硬失败(密钥/余额/模型不存在), 其余保守当瞬态。
func classifyProviderError(msg string) failureKind {
	m := strings.ToLower(msg)
	for _, kw := range []string{
		"invalid api key", "invalid_api_key", "incorrect api key", "unauthorized",
		"authentication", "insufficient_quota", "insufficient balance", "quota",
		"billing", "arrearage", "model not found", "model_not_found", "does not exist",
		"permission", "access denied",
	} {
		if strings.Contains(m, kw) {
			return failureFatal
		}
	}
	for _, kw := range []string{"context length", "maximum context", "too long", "invalid request", "invalid_parameter"} {
		if strings.Contains(m, kw) {
			return failureRequest
		}
	}
	return failureTransient
}

// Profile 是一个可用的模型接入点。
type Profile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	BaseURL string `json:"base_url"`
	APIKey  string `json:"-"` // 永不序列化: 健康快照/日志都可能被导出
	Model   string `json:"model"`
	Enabled bool   `json:"enabled"`
	// ReasoningEffort: 每 profile 独立的推理档位(空=provider 默认)。
	// 主/备模型可以不同档 —— 备份求快求稳, 主力可以更深思考。
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	// Format: 协议格式("" / "openai" / "anthropic")。混链 failover 可用。
	Format string `json:"format,omitempty"`
}

// PoolOptions 是池行为参数(零值走默认)。
type PoolOptions struct {
	MaxAttempts int           // 单个 profile 内的瞬态重试次数(默认 3)
	Backoff     time.Duration // 重试基础退避(默认 2s, 线性递增)
	Cooldown    time.Duration // 熔断冷却(默认 5min)
}

func (o PoolOptions) withDefaults() PoolOptions {
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 3
	}
	if o.Backoff <= 0 {
		o.Backoff = 2 * time.Second
	}
	if o.Cooldown <= 0 {
		o.Cooldown = 5 * time.Minute
	}
	return o
}

// ProfileHealth 是给控制台看的健康快照(不含任何凭据)。
type ProfileHealth struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Model    string    `json:"model"`
	Open     bool      `json:"open"`     // 熔断中
	Until    time.Time `json:"until"`    // 冷却截止(Open 时有意义)
	Failures int       `json:"failures"` // 连续失败计数
	LastOK   time.Time `json:"last_ok"`  // 最近一次成功
	LastErr  string    `json:"last_err"` // 最近一次错误(已脱敏)
	Reason   string    `json:"reason"`   // 熔断原因分类
	Calls    int64     `json:"calls"`    // 累计成功次数
}

type profileState struct {
	profile  Profile
	prov     *Provider
	open     bool
	until    time.Time
	failures int
	lastOK   time.Time
	lastErr  string
	reason   string
	calls    int64
}

// Pool 按链序尝试多个 profile, 硬失败首触熔断并换家。
// 熔断状态是**进程内**的: 控制面与 runner 各自持有自己的池(runner 经控制面
// 代理调用 LLM, 不持有密钥), 因此状态天然按进程隔离, 不需要跨进程协调。
type Pool struct {
	mu     sync.Mutex
	states []*profileState
	opts   PoolOptions
	now    func() time.Time // 可注入时钟, 让冷却契约可测
}

// NewPool 按给定顺序建池。顺序即优先级(链序 failover, 不做负载均衡 ——
// 主模型稳定可用时不该被随机分流到能力较弱的备份上)。
func NewPool(profiles []Profile, opts PoolOptions) *Pool {
	p := &Pool{opts: opts.withDefaults(), now: time.Now}
	for _, pr := range profiles {
		if strings.TrimSpace(pr.BaseURL) == "" || strings.TrimSpace(pr.Model) == "" {
			continue // 配置不全的条目直接忽略, 不放进链里制造无谓失败
		}
		if pr.ID == "" {
			pr.ID = pr.Name
		}
		p.states = append(p.states, &profileState{
			profile: pr,
			prov: New(Config{
				BaseURL: pr.BaseURL, APIKey: pr.APIKey, Model: pr.Model,
				ReasoningEffort: pr.ReasoningEffort, Format: pr.Format,
			}),
		})
	}
	return p
}

// SetClock 注入时钟(仅测试用)。
func (p *Pool) SetClock(fn func() time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if fn != nil {
		p.now = fn
	}
}

// Health 返回按链序排列的健康快照。
func (p *Pool) Health() map[string]ProfileHealth {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]ProfileHealth, len(p.states))
	now := p.now()
	for _, st := range p.states {
		open := st.open && now.Before(st.until)
		out[st.profile.ID] = ProfileHealth{
			ID: st.profile.ID, Name: st.profile.Name, Model: st.profile.Model,
			Open: open, Until: st.until, Failures: st.failures,
			LastOK: st.lastOK, LastErr: redactSecrets(st.lastErr, st.profile.APIKey),
			Reason: st.reason, Calls: st.calls,
		}
	}
	return out
}

// OrderedHealth 是给 UI 用的有序列表(链序即优先级)。
func (p *Pool) OrderedHealth() []ProfileHealth {
	h := p.Health()
	p.mu.Lock()
	ids := make([]string, 0, len(p.states))
	for _, st := range p.states {
		ids = append(ids, st.profile.ID)
	}
	p.mu.Unlock()
	out := make([]ProfileHealth, 0, len(ids))
	for _, id := range ids {
		out = append(out, h[id])
	}
	return out
}

// Models 返回链序模型名(计量与日志用)。
func (p *Pool) Models() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.states))
	for _, st := range p.states {
		out = append(out, st.profile.Model)
	}
	return out
}

// available 挑出当前未熔断的 profile(链序)。调用方须持锁。
func (p *Pool) available() []*profileState {
	now := p.now()
	out := make([]*profileState, 0, len(p.states))
	for _, st := range p.states {
		if st.open && now.Before(st.until) {
			continue
		}
		// 冷却到期: 半开 —— 放一次探测过去, 成功则复位, 失败则重新计时。
		st.open = false
		out = append(out, st)
	}
	return out
}

func (p *Pool) markSuccess(st *profileState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st.open = false
	st.failures = 0
	st.lastErr = ""
	st.reason = ""
	st.lastOK = p.now()
	st.calls++
}

func (p *Pool) markFailure(st *profileState, kind failureKind, msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st.failures++
	st.lastErr = truncate(msg, 300)
	st.reason = kind.String()
	// ★ 只有硬失败首触即断。瞬态用尽只累计数, 连续两次才断 ——
	// 一次网络抖动不该把唯一可用的模型拉黑。
	if kind == failureFatal || (kind == failureTransient && st.failures >= 2) {
		st.open = true
		st.until = p.now().Add(p.opts.Cooldown)
	}
}

// PoolResponse 在 Response 之上标注实际服务的 profile(计量必须按真实模型记)。
type PoolResponse struct {
	*Response
	ProfileID string
	Model     string
}

// Complete 按链序尝试, 直到成功或全部不可用。
func (p *Pool) Complete(ctx context.Context, system string, msgs []Message, maxTokens int) (*PoolResponse, error) {
	return p.CompleteAccept(ctx, system, msgs, maxTokens, nil)
}

// CompleteAccept 在 Complete 之上加**内容判据**: 传输层成功但 accept 判不合格
// (译文仍含源语言、JSON 结构不符、决策字段缺失…)时, 换链序下一家再试。
//
// 为什么需要: 池原本只认传输层成功, 而"HTTP 200 但内容不合格"是另一类失败 ——
// 报告翻译线上实测: 主模型把 JSON 字符串值里的中文当取证字面量逐字保留,
// 同一批换备模型立刻干净译出。这类失败传输层看不见, 判据只能由调用方给
// (池不该懂业务语义), 因此做成可选回调而不是内建规则。
//
// 三条硬边界(与既有失败分类一致):
//   - 内容不合格**不熔断**: profile 传输层健康, 拉黑它会连累渗透主链路;
//   - 不在本 profile 内重试内容不合格: 同样提示词再问一遍通常同样答案, 白烧 token;
//   - ctx 取消/超时立刻返回不切换; accept=nil 时与 Complete 完全等价。
func (p *Pool) CompleteAccept(ctx context.Context, system string, msgs []Message, maxTokens int,
	accept func(*Response) bool) (*PoolResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if len(p.states) == 0 {
		p.mu.Unlock()
		return nil, fmt.Errorf("llm pool is empty: configure at least one model profile")
	}
	candidates := p.available()
	// 拷贝切片与 opts, 后续网络调用不持锁。
	chain := append([]*profileState{}, candidates...)
	opts := p.opts
	p.mu.Unlock()

	if len(chain) == 0 {
		return nil, fmt.Errorf("all llm profiles are cooling down after failures; none is available")
	}

	var errs []string
	for _, st := range chain {
		resp, kind, err := p.tryProfile(ctx, st, system, msgs, maxTokens, opts)
		switch kind {
		case failureNone:
			if accept != nil && !accept(resp) {
				// 内容不合格: 传输层健康 → 不熔断、不本家重试, 直接换下一家。
				// 计入 lastErr 便于控制台看见"为什么换了模型"(不含凭据)。
				p.noteContentRejection(st)
				errs = append(errs, fmt.Sprintf("%s(content): response rejected by caller", st.profile.Name))
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			p.markSuccess(st)
			return &PoolResponse{Response: resp, ProfileID: st.profile.ID, Model: resp.Model}, nil
		case failureCanceled:
			// 用户主动停止: 不切换、不熔断, 原样上抛。
			return nil, err
		case failureRequest:
			// 请求本身有问题: 换模型也没用, 且不熔断(否则一次坏提示词打死整池)。
			return nil, err
		default:
			p.markFailure(st, kind, err.Error())
			errs = append(errs, fmt.Sprintf("%s(%s): %s", st.profile.Name, kind, truncate(err.Error(), 160)))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, fmt.Errorf("all llm profiles failed: %s", strings.Join(errs, "; "))
}

// noteContentRejection 记录内容级拒绝(可观测), 但**不动熔断与成功计数** ——
// 传输层是健康的, 这次调用也不该算成功。
func (p *Pool) noteContentRejection(st *profileState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st.lastErr = "response rejected by caller (content check)"
	st.reason = "content"
}

// tryProfile 在单个 profile 内做瞬态退避重试; 硬失败/请求错误立即返回。
func (p *Pool) tryProfile(ctx context.Context, st *profileState, system string, msgs []Message,
	maxTokens int, opts PoolOptions) (*Response, failureKind, error) {
	var lastErr error
	var lastKind failureKind
	for attempt := 0; attempt < opts.MaxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, failureCanceled, ctx.Err()
			case <-time.After(time.Duration(attempt) * opts.Backoff):
			}
		}
		resp, kind, err := st.prov.completeOnce(ctx, system, msgs, maxTokens)
		if kind == failureNone {
			return resp, failureNone, nil
		}
		lastErr, lastKind = err, kind
		if kind != failureTransient {
			return nil, kind, err
		}
	}
	return nil, lastKind, fmt.Errorf("retries exhausted: %w", lastErr)
}

// redactSecrets 兜底脱敏: provider 的错误正文可能回显 Authorization 头。
func redactSecrets(s, key string) string {
	if s == "" {
		return s
	}
	if key != "" && len(key) >= 6 {
		s = strings.ReplaceAll(s, key, "****")
	}
	return s
}
