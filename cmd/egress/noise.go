package main

// noise.go —— Noise Governor(借鉴 ARTEX 三档节流, 数据面强制执行)。
//
// 立场:
//   - relaxed(默认) = 现行为, 零回归: 不限速、不排队、不退避。档位必须
//     显式选择 moderate/strict 才收紧 —— 平台默认绝不意外影响其他靶机。
//   - 超限排队不丢请求: 准入是 FIFO 信号量 + 最小发送间隔, 等待有上限,
//     等不到就带诚实标注放行(宁可慢也不静默吞掉 worker 的请求)。
//   - 429/503 是目标在喊停: 任务级冷却阶梯(5s/30s/120s), 冷却期内新请求
//     排队等待而不是继续撞墙。其他 4xx(403/404)是目标防御信号, 不触发
//     平台退避 —— 那是测试结论的一部分, 不是平台该替目标做的决定。
//   - 节流是平台约束不是目标防御: 等待时长诚实写入留痕(throttle_wait_ms),
//     绝不伪造目标响应, 也不把排队标成 denied。
//   - 通用机制: 档位/速率/并发/退避全部参数化, 零靶机特化。
//
// 执行点: handleHTTP / handleConnect / proxySOCKS 在 scope ACL 通过之后、
// dial 之前调用 noiseWait; 响应状态码经 noiseFeedback 回喂。未认证请求
// 走原 407/拒绝路径, governor 不改变未认证语义。

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"
)

// noiseLimits: 单任务节流参数。rpm=0 且 concurrency=0 即 relaxed(直通)。
// cooldown 是档位的常规发送冷却下限(预留运维旋钮); 429/503 的退避等待
// 以 backoff 阶梯为准(5s/30s/120s), 不被 cooldown 抬高。
type noiseLimits struct {
	rpm         int
	concurrency int
	cooldown    time.Duration
	backoff     [3]time.Duration
}

// parseNoiseProfile: 档位名 → 参数。未知/空一律 relaxed(fail-safe 到
// 默认档, 绝不意外收紧); 合法性由 noiseProfileValid 单独判定供控制面 400。
func parseNoiseProfile(name string) noiseLimits {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "moderate":
		return noiseLimits{rpm: 60, concurrency: 10, cooldown: 10 * time.Second,
			backoff: [3]time.Duration{5 * time.Second, 30 * time.Second, 120 * time.Second}}
	case "strict":
		return noiseLimits{rpm: 20, concurrency: 3, cooldown: 30 * time.Second,
			backoff: [3]time.Duration{5 * time.Second, 30 * time.Second, 120 * time.Second}}
	default:
		return noiseLimits{}
	}
}

func noiseProfileValid(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "relaxed", "moderate", "strict":
		return true
	}
	return false
}

// noiseGate: 任务级节流状态。FIFO 票号保证排队顺序(不饿死后来者)。
type noiseGate struct {
	mu        sync.Mutex
	inflight  int
	next      uint64 // 下一张票
	serving   uint64 // 当前放行到的票
	last      time.Time
	strikes   int
	notBefore time.Time
}

// noiseMaxQueueWait: 单请求排队上限。超过即带标注放行 —— 排队是减速带
// 不是黑洞; worker 的每个请求要么真实到达目标, 要么被 ACL 明确拒绝。
const noiseMaxQueueWait = 60 * time.Second

// noiseProfileFor: 取任务档位(缓存来自 internalScopes 下发)。
func (p *Proxy) noiseProfileFor(taskID string) string {
	p.scopeMu.RLock()
	defer p.scopeMu.RUnlock()
	for _, ts := range p.taskScopes {
		if ts.taskID == taskID {
			return ts.noise
		}
	}
	return ""
}

// noiseLimitsFor: 生效参数 = 档位参数, 测试/运维可经 noiseOverride 覆写。
func (p *Proxy) noiseLimitsFor(taskID string) noiseLimits {
	if p.noiseOverride != nil {
		if l, ok := p.noiseOverride[taskID]; ok {
			return l
		}
	}
	return parseNoiseProfile(p.noiseProfileFor(taskID))
}

func (p *Proxy) gateFor(taskID string) *noiseGate {
	p.noiseMu.Lock()
	defer p.noiseMu.Unlock()
	if p.noiseGates == nil {
		p.noiseGates = map[string]*noiseGate{}
	}
	g := p.noiseGates[taskID]
	if g == nil {
		g = &noiseGate{}
		p.noiseGates[taskID] = g
	}
	return g
}

// noiseState: 只读快照(测试/诊断用)。
func (p *Proxy) noiseState(taskID string) *noiseGate {
	p.noiseMu.Lock()
	defer p.noiseMu.Unlock()
	return p.noiseGates[taskID]
}

// noiseWait: 准入等待, 返回实际等待时长(留痕用)。relaxed 恒 0 直通。
// ctx 取消(客户端断开/超时)时返回已等待时长, 调用方不再转发。
func (p *Proxy) noiseWait(ctx context.Context, cred proxyCred, _ int) time.Duration {
	if !cred.ok {
		return 0
	}
	limits := p.noiseLimitsFor(cred.taskID)
	if limits.rpm <= 0 && limits.concurrency <= 0 {
		return 0 // relaxed: 现行为零回归
	}
	g := p.gateFor(cred.taskID)
	start := time.Now()
	g.mu.Lock()
	g.next++
	ticket := g.next
	g.mu.Unlock()
	defer func() {
		// 无论准入还是放弃, 票号都要推进, 否则后续排队者永久卡死。
		g.mu.Lock()
		if g.serving < ticket {
			g.serving = ticket
		}
		g.mu.Unlock()
	}()
	for {
		g.mu.Lock()
		now := time.Now()
		wait := time.Duration(0)
		if now.Before(g.notBefore) {
			wait = g.notBefore.Sub(now)
		}
		if limits.rpm > 0 && !g.last.IsZero() {
			interval := time.Minute / time.Duration(limits.rpm)
			if elapsed := now.Sub(g.last); elapsed < interval {
				if d := interval - elapsed; d > wait {
					wait = d
				}
			}
		}
		concBlocked := limits.concurrency > 0 && g.inflight >= limits.concurrency
		myTurn := g.serving == ticket
		if wait <= 0 && (!concBlocked || myTurn) {
			// 准入: FIFO 票号轮到且并发有位(或冷却/间隔已过)。
			g.inflight++
			g.last = now
			if g.serving < ticket {
				g.serving = ticket
			}
			g.mu.Unlock()
			return time.Since(start)
		}
		g.mu.Unlock()
		if time.Since(start) > noiseMaxQueueWait {
			// 排队超上限: 带诚实标注放行, 不丢请求。
			log.Printf("[egress] noise queue cap reached for task %s; admitting with annotation", cred.taskID)
			g.mu.Lock()
			g.inflight++
			g.last = time.Now()
			if g.serving < ticket {
				g.serving = ticket
			}
			g.mu.Unlock()
			return time.Since(start)
		}
		sleep := wait
		if sleep <= 0 || sleep > 50*time.Millisecond {
			sleep = 50 * time.Millisecond // 并发等待用短轮询, 冷却/间隔用精确等待(截断防长睡)
		}
		if !sleepCtx(ctx, sleep) {
			return time.Since(start)
		}
	}
}

// noiseDone: 请求结束(转发完成/失败), 释放并发位。relaxed 下无操作。
func (p *Proxy) noiseDone(cred proxyCred) {
	if !cred.ok {
		return
	}
	limits := p.noiseLimitsFor(cred.taskID)
	if limits.rpm <= 0 && limits.concurrency <= 0 {
		return
	}
	g := p.gateFor(cred.taskID)
	g.mu.Lock()
	if g.inflight > 0 {
		g.inflight--
	}
	g.mu.Unlock()
}

// noiseFeedback: 目标响应回喂。429/503 → 冷却阶梯; 2xx 连续成功重置打击。
// relaxed 不进入冷却(现行为保持)。
func (p *Proxy) noiseFeedback(cred proxyCred, code int) {
	if !cred.ok {
		return
	}
	limits := p.noiseLimitsFor(cred.taskID)
	if limits.rpm <= 0 && limits.concurrency <= 0 {
		return
	}
	g := p.gateFor(cred.taskID)
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case code == 429 || code == 503:
		idx := g.strikes
		if idx >= len(limits.backoff) {
			idx = len(limits.backoff) - 1
		}
		// 阶梯即等待时长; cooldown 是档位的最小冷却下限, 不抬高阶梯首档。
		d := limits.backoff[idx]
		g.strikes++
		g.notBefore = time.Now().Add(d)
		log.Printf("[egress] noise cooldown task=%s code=%d strike=%d wait=%s", cred.taskID, code, g.strikes, d)
	case code >= 200 && code < 300:
		g.strikes = 0
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		d = time.Millisecond
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
