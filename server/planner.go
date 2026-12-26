package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/llm"
	"github.com/charliezhang0216/mr.right/core/scope"
)

// Planner: 每任务一个循环(事件驱动简化版: 轮次驱动)。
// 每轮: 读态势(scope/资产/意图/发现) → LLM 决策(派意图或宣告完成) → 等待本轮 worker 全部结束 → 下一轮。
// 未做 debounce 唤醒与共享 todolist(简化设计, 演进方向见架构版 §3.1)。

type budget struct {
	MaxRounds int `json:"max_rounds"`
	Workers   int `json:"workers"`
	MaxTurns  int `json:"max_turns"`
	// ★ 动态预算(ADR-010): 基础轮次用完时, 若覆盖 frontier 仍有空白维度,
	// 自动追加最多 ExtendRounds 轮(未设置默认 2, 传负数禁用)。
	// 背景: 早期实测中多步业务逻辑漏洞漏检多为"预算深度"问题——planner 已
	// 派了 session/business-logic 意图但轮次耗尽, 深链验证没机会执行。
	ExtendRounds int `json:"extend_rounds"`
	// ★ ADR-016 两阶段范式: "off" 显式禁用 Phase A 业务建模(回退旧范式,
	// 回归对照/滚动升级用); 空/其他值默认启用。
	Modeling string `json:"modeling"`
	// ★ #194 token 硬顶(借鉴 ARTEX): 任务级累计输入/输出 token 上限,
	// 0=不限(默认零回归)。命中后 planner 按预算耗尽收尾, worker 429 降级。
	MaxInputTokens  int64 `json:"max_input_tokens"`
	MaxOutputTokens int64 `json:"max_output_tokens"`
}

func (s *Server) startPlanner(taskID string) {
	s.startPlannerFrom(taskID, 0)
}

// plannerRoundCeiling: 本次执行的绝对轮次天花板。
// 取 max(base, min(base*2, 40)) + extend —— 2× 与 40 是防烧钱封顶(小预算任务
// 不被大模型拖进长尾), extend 是覆盖 frontier 未闭合时的有界追加。
// ★ 必须用**有效 base**(Phase B 派生后)调用: 派生抬高 base 后 ceiling 同步抬高,
// 续跑水位才不会被原始 ceiling 卡死(PC-01)。封顶语义不回归(PC-02)。
func plannerRoundCeiling(base, extend int) int {
	ceiling := base
	if derivedCap := min(base*2, 40); derivedCap > ceiling {
		ceiling = derivedCap
	}
	return ceiling + extend
}

// plannerReg: planner 注册句柄。指针身份唯一 —— context.CancelFunc 是闭包,
// 同一字面量产生的不同闭包 reflect 代码指针相同, 无法区分多次注册;
// 用 *plannerReg 指针比对才能保证「旧协程退出只清理自己的注册」(PR-04)。
type plannerReg struct {
	cancel context.CancelFunc
}

// forgetPlannerIfSelf: 身份比对清理。旧协程退出可能晚于 resume 注册新协程,
// 无条件 delete 会把新句柄删掉 —— 之后 pause/stop 找不到 cancel, 新协程失控
// (继续派单/烧预算)。仅当当前注册就是自己时才删除; 幂等。
func (s *Server) forgetPlannerIfSelf(taskID string, self *plannerReg) {
	s.mu.Lock()
	if s.planners[taskID] == self {
		delete(s.planners, taskID)
	}
	s.mu.Unlock()
}

// startPlannerFrom: startRound>0 表示续跑(重启恢复/stop 后 start),
// 轮次水位从 intents 表 max(round)+1 续接, 预算语义=任务累计轮次而非
// 本次进程运行轮次(ADR-015b)。startRound=0 为全新任务从 1 开始。
func (s *Server) startPlannerFrom(taskID string, startRound int) {
	// ★ #201 纵深防御: 已归档任务不可启动(API 层已 409; 这里挡住任何
	// 未来新增的启动路径)。归档语义 = 冻结, 先取消归档才可能续跑。
	gctx, gcancel := context.WithTimeout(context.Background(), 5*time.Second)
	var archivedAt *time.Time
	if err := s.pool.QueryRow(gctx, `SELECT archived_at FROM tasks WHERE id=$1`, taskID).Scan(&archivedAt); err == nil && archivedAt != nil {
		gcancel()
		log.Printf("[planner %s] start refused: task is archived", taskID)
		return
	}
	gcancel()
	s.mu.Lock()
	if s.planners == nil { // 极简构造的 Server(测试夹具)也要安全
		s.planners = map[string]*plannerReg{}
	}
	if _, ok := s.planners[taskID]; ok {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	reg := &plannerReg{cancel: cancel}
	s.planners[taskID] = reg
	s.mu.Unlock()

	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status='running', updated_at=now() WHERE id=$1`, taskID)
	msg := "planner started"
	if startRound > 1 {
		msg = fmt.Sprintf("planner resumed at round %d (watermark from intents)", startRound)
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": msg})
	go s.plannerLoop(ctx, taskID, startRound, reg)
}

// resumeRound: 从 intents 水位计算续跑起点。无任何意图 → 1(全新)。
func (s *Server) resumeRound(ctx context.Context, taskID string) int {
	var maxRound int
	_ = s.pool.QueryRow(ctx, `SELECT coalesce(max(round),0) FROM intents WHERE task_id=$1`, taskID).Scan(&maxRound)
	return maxRound + 1
}

func (s *Server) stopPlanner(taskID string) {
	s.mu.Lock()
	reg, ok := s.planners[taskID]
	delete(s.planners, taskID)
	s.mu.Unlock()
	if ok {
		reg.cancel()
	}
	s.stopSandbox(taskID)
	ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status='stopped', updated_at=now() WHERE id=$1 AND status IN ('running','paused')`, taskID)
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "task stopped by user"})
}

// pauseTask: 软停(借鉴 ARTEX pause/resume)。与 stopPlanner 的本质区别:
// 不杀沙箱、不打断在飞 worker —— 在飞意图跑完写回(drain)后自然收敛,
// planner 在轮次边界看到 paused 即退出, 不再派新意图。
// 状态置 paused 由调用方(controlTask)在 CAS 成功后执行; 这里只取消
// planner 的派单循环。在飞 runSandbox 用的是独立 ctx, 不受 cancel 影响。
func (s *Server) pauseTask(taskID string) {
	s.mu.Lock()
	reg, ok := s.planners[taskID]
	delete(s.planners, taskID)
	s.mu.Unlock()
	if ok {
		reg.cancel()
	}
	ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	// CAS: 只把 running 置 paused(控制面已先 CAS 的场景幂等; 直接调用
	// 也绝不把 created/done/failed 打成 paused)。
	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status='paused', updated_at=now() WHERE id=$1 AND status='running'`, taskID)
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "task paused by user (in-flight intents will drain; resume to continue)",
	})
	s.sseHub.publish(taskID)
}

// sandboxCtx: 在飞沙箱的专用 context —— 与 planner 派单循环解耦。
// pause 的 drain 语义靠它成立: planner 被 cancel 后不再派新意图, 但已起
// 的 runSandbox 用独立 ctx 跑完写回; stop/delete 仍经 stopSandbox 硬杀容器。
// 超时兜底(2h)防无人值守任务无限挂起; 正常路径容器随 cmd.Run 结束而 --rm。
func sandboxCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Hour)
}

// taskPaused: 派单前的确定性闸门。planner 每轮开头检查 —— paused 即停止
// 派新意图(在飞沙箱由 sandboxCtx 跑完, drain 语义)。
func (s *Server) taskPaused(ctx context.Context, taskID string) bool {
	var st string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, taskID).Scan(&st)
	return st == "paused"
}

// errTaskPaused: decide 闸门的哨兵错误 —— 轮次循环据此静默退出,
// 任务保持 paused(不 finishTask、不打 failed), 等 resume 水位续跑。
var errTaskPaused = errors.New("task paused by operator")

func (s *Server) finishTask(taskID, status, result string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// ★ CAS(PR-01/PR-02): 终态只允许从 running 转移。用户 stop/pause 先落库时,
	// 后到的 planner 收尾不得把 stopped/paused 改写成 done/failed —— 用户意图优先。
	// paused 不是终态: 覆盖它会让 resume 409(只有 paused 可 resume), 断点续跑失效。
	tag, _ := s.pool.Exec(ctx, `UPDATE tasks SET status=$2, result=$3, updated_at=now() WHERE id=$1 AND status='running'`, taskID, status, result)
	applied := tag.RowsAffected() > 0
	// 活动留痕始终保留(诚实呈现 planner 的结论); 被用户控制抢占时如实标注,
	// 不伪造「任务已 done/failed」—— 状态归用户, 结论归审计。
	msg := "task " + status
	if !applied {
		msg = "planner finish (" + status + ") superseded by user control; task state preserved"
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": msg, "result": result, "applied": applied})
	// 终态推送/流量佐证/沙箱回收仅在实际转移成功时执行。被抢占说明用户已
	// stop(沙箱已回收)或 pause(drain 语义: 不能杀在飞 worker), 重复执行会破坏语义。
	if applied {
		// ★ P2-7: 任务终态推送。通知失败只记日志, 不影响任务收尾。
		if status == "done" || status == "failed" {
			s.emitNotify(ctx, taskID, "task_"+status, "", "任务"+status, truncateStr(result, 800),
				map[string]any{"status": status})
		}
		// ★ 流量佐证(ADR-009): 终态后用 egress 流量留痕对高危发现做服务端佐证(独立于执行面)
		if status == "done" {
			s.corroborateFindings(ctx, taskID)
		}
		s.stopSandbox(taskID)
	}
	// 注册句柄的清理由 plannerLoop 的 defer 按身份比对负责(forgetPlannerIfSelf),
	// 这里不再无条件 delete —— 避免删掉 resume 注册的新协程句柄(PR-04)。
}

func (s *Server) plannerLoop(ctx context.Context, taskID string, startRound int, reg *plannerReg) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[planner %s] panic: %v", taskID, r)
			s.finishTask(taskID, "failed", fmt.Sprintf("planner panic: %v", r))
		}
		// ★ PR-04: 只清理自己的注册。旧协程退出晚于 resume 注册新协程时,
		// 无条件 delete 会删掉新句柄 → 新协程失控。身份比对保证幂等且不误删。
		s.forgetPlannerIfSelf(taskID, reg)
	}()

	prov, b, scope, goal, title, err := s.plannerContext(ctx, taskID)
	if err != nil {
		s.finishTask(taskID, "failed", err.Error())
		return
	}

	// ★ 跨任务知识复利(P1): 启动/续跑时继承同授权 scope 主机上既有任务积累的
	// 客观知识(端点/凭据/门槛/业务面/模型结构)。幂等 —— 已有同 dedup 键的
	// 任务资产不重复写; 不同主机绝不互借。失败只留痕, 不阻塞任务启动。
	if n := s.inheritGlobalAssets(ctx, taskID, scope); n > 0 {
		log.Printf("[planner %s] inherited %d global assets", taskID, n)
	}

	// ★ 动态预算(ADR-010): 基础轮次用完后, 覆盖 frontier 仍有空白 → 自动追加扩展轮。
	extend := b.ExtendRounds
	if extend == 0 {
		extend = 2 // 未配置默认追加 2 轮
	}
	if extend < 0 {
		extend = 0 // 负数显式禁用
	}
	// 本次执行的绝对预算天花板。新模块可消耗有界派生额度，
	// done/空派单重试不能每轮重新追加 extend 或无限抬高轮数。
	// ★ 续跑修复(PC-01): ceiling 必须跟随**有效 base**(Phase B 派生后),
	// 否则续跑水位落在 [原始ceiling, 派生base+extend] 区间时被原始 ceiling
	// 卡死, 循环几乎不进即收尾(running 窗口极短, Pause/Resume 按钮闪跳)。
	roundCeiling := plannerRoundCeiling(b.MaxRounds, extend)

	// ★ ADR-015b 轮次水位: 续跑(重启恢复/stop→start)从 intents 水位续接,
	// 不再从 1 重计 —— 否则重启一次预算就翻倍, 且 situation 轮次语境失真。
	if startRound < 1 {
		startRound = 1
	}

	// ★ ADR-016 Phase A 业务建模: 渗透前先以测试工程师视角建应用模型。
	// 建模轮与渗透轮共用 intents 水位(mode='model'); 续跑时已有完整模型
	// 直接跳过(重启不重烧建模预算)。建模轮计入总预算 —— 派生预算(Step 2)
	// 会按模型规模补偿; 显式 budget.modeling=off 回退旧范式。
	if modelingEnabled(b) && !s.appModelComplete(ctx, taskID) {
		next, ok := s.runModelingPhase(ctx, taskID, prov, b, scope, goal, title, startRound)
		if ctx.Err() != nil {
			return
		}
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "phase A modeling finished", "gate_passed": ok, "next_round": next,
		})
		if next > startRound {
			startRound = next
		}
	}

	// ★ ADR-016 Phase B 计划编译: 模型 → 测试矩阵(模块×维度) + 派生轮数。
	// 预算软上限: 派生值只抬高不压低用户显式预算; 建模轮已消耗的额度
	// 由派生公式补偿(公式含建模轮), 大目标不再被拍脑袋 max_rounds 卡死。
	if m := s.loadAppModel(ctx, taskID); m != nil {
		if p := compileTestPlan(m, b); p != nil {
			s.saveTestPlan(ctx, taskID, p)
			if p.DerivedRounds > b.MaxRounds {
				s.logActivity(ctx, taskID, "", "system", map[string]any{
					"msg":      "round budget derived from application model",
					"original": b.MaxRounds, "derived": p.DerivedRounds,
					"cells": len(p.Cells), "modeling_rounds": p.ModelingRounds,
				})
				b.MaxRounds = p.DerivedRounds
				// ★ PC-01: base 抬高后 ceiling 同步重算 —— 否则续跑水位被
				// 原始 ceiling 卡死, 派生轮永远跑不到(瞬间收尾)。
				roundCeiling = plannerRoundCeiling(b.MaxRounds, extend)
			}
		}
	}

	status, result := runPlannerRounds(ctx, startRound, b.MaxRounds, extend, roundCeiling, plannerRoundOps{
		refresh: func() int {
			s.refreshTestPlan(ctx, taskID)
			s.refreshPlanStatus(ctx, taskID)
			if p := s.loadTestPlan(ctx, taskID); p != nil {
				return p.DerivedRounds
			}
			return b.MaxRounds
		},
		// ★ 事实驱动攻击链(P0): 每轮决策前先放行前置事实已就绪的挂起意图。
		// 上一轮 worker 写回的事实让链条自动推进, 不依赖 LLM 重新想起下一步。
		dispatch: func(round int) bool {
			return s.dispatchWaitingIntents(ctx, taskID, round, b)
		},
		gaps: func() []string {
			gaps := append(s.coverageGaps(ctx, taskID), s.planGaps(ctx, taskID)...)
			for _, role := range missingModelRoles(s.loadAppModel(ctx, taskID)) {
				gaps = append(gaps, "missing-role:"+role)
			}
			return gaps
		},
		decide: func(round, limit int, notice string) (*plannerDecision, error) {
			// ★ pause/drain: 每轮决策前查任务状态 —— paused 即停止派新意图。
			// 用独立查询 ctx(planner ctx 可能已被 pauseTask cancel)。
			// 在飞沙箱用独立 ctx 跑完写回; 返回哨兵错误让循环静默退出(不 finishTask,
			// 任务保持 paused 等 resume)。
			qctx, qc := context.WithTimeout(context.Background(), 5*time.Second)
			paused := s.taskPaused(qctx, taskID)
			// ★ #194 token 硬顶: 决策前查累计用量 —— 命中即按预算耗尽收尾。
			// 与 pause 检查共用独立 ctx(planner ctx 可能已被 cancel)。
			budgetErr := s.checkTokenBudget(qctx, taskID)
			qc()
			if paused {
				return nil, errTaskPaused
			}
			if budgetErr != nil {
				return nil, budgetErr
			}
			situation := s.buildSituation(ctx, taskID, scope, round) + notice
			decision, err := s.askPlanner(ctx, prov, title, goal, scope, situation, round, limit)
			if err == nil {
				s.recordLLMUsage(ctx, taskID, "planner", decision.model, decision.usage)
				// ★ LLM Recording: planner 决策对话留痕(截断+脱敏)。
				s.recordLLMCall(ctx, taskID, "planner", decision.model, plannerSystem,
					[]llm.Message{{Role: "user", Content: situation}}, decision.rawText, decision.usage)
			}
			return decision, err
		},
		execute: func(round int, decision *plannerDecision) error {
			return s.executePlannerRound(ctx, taskID, round, b, decision)
		},
	})
	if ctx.Err() == nil && status != "" {
		s.finishTask(taskID, status, result)
	}
}

// plannerRoundOps 只隔离外部IO，使实际轮次/终止闸门可离线回归；不改变
// Server/DB/LLM契约。partial沿用stopped终态，不引入新的生命周期状态。
type plannerRoundOps struct {
	refresh func() int
	gaps    func() []string
	decide  func(round, limit int, notice string) (*plannerDecision, error)
	execute func(round int, decision *plannerDecision) error
	// ★ P0: 放行前置事实已就绪的挂起意图(返回 true=本轮有真实执行)。
	// nil=无依赖机制(旧调用方/离线回归), 行为与引入前完全一致。
	dispatch func(round int) bool
}

func runPlannerRounds(ctx context.Context, startRound, baseRounds, extend, ceiling int, ops plannerRoundOps) (string, string) {
	limit := min(baseRounds+extend, ceiling)
	stalls := 0
	notice := ""
	for round := startRound; round <= limit; round++ {
		if ctx.Err() != nil {
			return "", ""
		}
		if derived := ops.refresh(); derived > baseRounds {
			baseRounds = min(derived, ceiling-extend)
			limit = min(baseRounds+extend, ceiling)
		}
		if round > baseRounds && len(ops.gaps()) == 0 {
			return "done", fmt.Sprintf("coverage frontier closed after %d rounds", round-1)
		}
		// ★ P0 事实驱动: 前置事实已就绪的挂起意图先行执行(链条自动推进)。
		// 有真实执行就不问 LLM —— 省一次决策, 也避免 LLM 重复派同方向意图。
		if ops.dispatch != nil && ops.dispatch(round) {
			stalls = 0
			notice = ""
			continue
		}
		// ★ P2-13/P2-14 长思考模型输出额度容错(2026-11-30 实测): v4-pro 偶发
		// 把额度全花在 reasoning 上 → content 为空, 或 JSON 在字符串中间被
		// max_tokens 截断。两者都是瞬态异常不是任务失败 —— worker 已验证的
		// critical 发现不该被一次坏响应打成 failed。坏响应在**同一轮内**有界
		// 重试一次(不烧轮次预算, 提醒压缩输出), 连续两次仍坏则按预算耗尽口径
		// 收尾(已有发现保留)。硬失败(401/网络)与完整但格式坏的 JSON 仍立即
		// failed, 不吞错。
		var decision *plannerDecision
		var err error
		for attempt := 0; ; attempt++ {
			decision, err = ops.decide(round, limit, notice)
			if ctx.Err() != nil {
				return "", ""
			}
			if err == nil || !isTransientDecisionError(err) || attempt >= 1 {
				break
			}
			if isTruncatedDecisionError(err) {
				notice = "\nSYSTEM: your previous response was truncated by the output token limit (JSON cut off mid-string). Respond NOW with the JSON decision object only — keep the reasoning field under 20 words, at most 2 intents, no prose outside JSON."
			} else {
				notice = "\nSYSTEM: your previous response was empty (all output budget spent on thinking, no JSON emitted). Respond NOW with the JSON decision object only — keep reasoning minimal."
			}
		}
		if err != nil {
			// ★ pause/drain: 操作员软停 —— 静默退出, 任务保持 paused 等 resume。
			if errors.Is(err, errTaskPaused) {
				return "", ""
			}
			// ★ token 硬顶(#194): 按预算耗尽口径收尾 —— 保留已有发现,
			// 如实呈现未闭合缺口, 不打 failed、不静默。
			if errors.Is(err, errTokenBudgetExhausted) {
				return "stopped", partialCoverageResult("token budget exhausted", ops.gaps())
			}
			if isTransientDecisionError(err) {
				return "stopped", partialCoverageResult("planner produced empty/truncated decisions twice", ops.gaps())
			}
			return "failed", "planner llm error: " + err.Error()
		}
		if decision == nil {
			return "failed", "planner returned no decision"
		}
		if decision.done || len(decision.intents) == 0 {
			gaps := ops.gaps() // done和空派单均不可绕过确定性缺口闸门
			if len(gaps) == 0 {
				return "done", decision.summaryOr("coverage frontier closed; exploration converged")
			}
			stalls++
			if stalls >= 2 || round >= limit {
				return "stopped", partialCoverageResult("planner returned done/no executable directions", gaps)
			}
			notice = "\nDETERMINISTIC COMPLETION VETO: unresolved gaps: " + strings.Join(gaps, ", ") + ". Dispatch evidence-backed tests for testable gaps; request the exact missing roles instead of guessing. If blocked, report partial coverage, NEVER coverage complete.\n"
			continue // 最多一次补规划，仍消耗固定轮次预算
		}
		stalls = 0
		notice = ""
		if err := ops.execute(round, decision); err != nil {
			if ctx.Err() != nil {
				return "", ""
			}
			return "failed", err.Error()
		}
	}
	if ctx.Err() != nil {
		return "", ""
	}
	ops.refresh() // 最后一轮执行证据也必须进入预算耗尽闸门
	if gaps := ops.gaps(); len(gaps) > 0 {
		return "stopped", partialCoverageResult("budget exhausted", gaps)
	}
	return "done", fmt.Sprintf("budget exhausted after %d rounds; deterministic coverage gaps closed", limit)
}

func partialCoverageResult(reason string, gaps []string) string {
	return "partial coverage: " + reason + "; unresolved gaps: " + strings.Join(gaps, ", ")
}

func (s *Server) executePlannerRound(ctx context.Context, taskID string, round int, b budget, decision *plannerDecision) error {
	s.logActivity(ctx, taskID, "", "plan", map[string]any{
		"round": round, "reasoning": decision.reasoning, "intents": decision.intents,
	})
	// ★ 事实驱动攻击链(P0): 依赖未就绪的意图不派单 —— 落库为 pending 挂起,
	// 每轮开头由 dispatchWaitingIntents 在事实到位后自动放行。
	// 不丢意图(planner 的链条规划是资产), 也不空转(未就绪不烧 worker 预算)。
	est := s.establishedFacts(ctx, taskID)
	var ids []string
	var waiting []plannerIntent
	hasDeep := false
	for i, in := range decision.intents {
		req := sanitizeRequires(in.Requires)
		ready := factRequirementsMet(req, est)
		// 并发上限只约束本轮真正执行的意图; 挂起等事实的不占 workers 名额。
		if ready && len(ids) >= b.Workers {
			break
		}
		if !ready && len(waiting) >= b.Workers {
			break // 挂起队列同样有界, 防 LLM 一次塞爆依赖链
		}
		mode := "normal"
		if in.Mode == "deep" && !hasDeep {
			mode = "deep"
			hasDeep = true
		}
		reqB, _ := json.Marshal(req)
		var id string
		err := s.pool.QueryRow(ctx, `
			INSERT INTO intents(task_id, round, seq, objective, target, mode, requires)
			VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			taskID, round, i+1, in.Objective, in.Target, mode, reqB).Scan(&id)
		if err != nil {
			log.Printf("[planner %s] insert intent: %v", taskID, err)
			continue
		}
		if !factRequirementsMet(req, est) {
			waiting = append(waiting, in)
			s.logActivity(ctx, taskID, id, "system", map[string]any{
				"msg": "intent waiting on facts", "objective": in.Objective, "requires": req,
			})
			continue
		}
		ids = append(ids, id)
		s.logActivity(ctx, taskID, id, "system", map[string]any{"msg": "intent created", "objective": in.Objective, "target": in.Target, "mode": mode})
	}
	if len(ids) == 0 && len(waiting) == 0 {
		return fmt.Errorf("could not persist intents")
	}
	if len(ids) == 0 {
		// 全部意图都在等前置事实: 本轮不烧沙箱, 下一轮事实到位后自动放行。
		return nil
	}
	// 保留原沙箱策略：deep仅意图级翻倍，单轮失败留痕后继续。
	turns := max(b.MaxTurns, 12)
	if err := s.runSandbox(ctx, taskID, ids, turns); err != nil {
		s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "sandbox round failed: " + err.Error()})
		for _, id := range ids {
			_, _ = s.pool.Exec(ctx, `UPDATE intents SET status='failed', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed','running')`, id)
		}
	}
	return nil
}

// dispatchWaitingIntents: 放行前置事实已全部就绪的挂起意图(P0 事实驱动攻击链)。
// 挂起意图 = status='pending' 且 requires 非空。事实到位(上一轮 worker 写回)
// 后按创建序取最多 workers 个执行, 返回是否发生了真实执行。
// 无挂起/未就绪 → false, 轮次循环照常走 LLM 决策(不改变旧行为)。
func (s *Server) dispatchWaitingIntents(ctx context.Context, taskID string, round int, b budget) bool {
	est := s.establishedFacts(ctx, taskID)
	rows, err := s.pool.Query(ctx, `
		SELECT id, objective, target, mode, requires FROM intents
		WHERE task_id=$1 AND status='pending' AND requires<>'[]'::jsonb
		ORDER BY round, seq, created_at LIMIT 24`, taskID)
	if err != nil {
		return false
	}
	type wi struct {
		id, objective, target, mode string
		req                         []string
	}
	var ready []wi
	for rows.Next() {
		var w wi
		var reqB []byte
		if rows.Scan(&w.id, &w.objective, &w.target, &w.mode, &reqB) != nil {
			continue
		}
		_ = json.Unmarshal(reqB, &w.req)
		if factRequirementsMet(w.req, est) {
			ready = append(ready, w)
		}
	}
	rows.Close()
	if len(ready) == 0 {
		return false
	}
	workers := b.Workers
	if workers < 1 {
		workers = 1
	}
	if len(ready) > workers {
		ready = ready[:workers]
	}
	var ids []string
	for _, w := range ready {
		ids = append(ids, w.id)
		s.logActivity(ctx, taskID, w.id, "system", map[string]any{
			"msg": "intent dispatched (precondition facts established)", "objective": w.objective, "requires": w.req,
		})
	}
	turns := max(b.MaxTurns, 12)
	if err := s.runSandbox(ctx, taskID, ids, turns); err != nil {
		s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "sandbox round failed: " + err.Error()})
		for _, id := range ids {
			_, _ = s.pool.Exec(ctx, `UPDATE intents SET status='failed', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed','running')`, id)
		}
	}
	return true
}

func (s *Server) plannerContext(ctx context.Context, taskID string) (*llm.Pool, budget, []string, string, string, error) {
	prov, err := s.llmPool(ctx)
	if err != nil {
		return nil, budget{}, nil, "", "", fmt.Errorf("LLM not configured: add a model profile or set api_key in /api/llm")
	}
	var scopeB, budgetB []byte
	var goal, title string
	err = s.pool.QueryRow(ctx, `SELECT title, goal, scope, budget FROM tasks WHERE id=$1`, taskID).
		Scan(&title, &goal, &scopeB, &budgetB)
	if err != nil {
		return nil, budget{}, nil, "", "", err
	}
	var scope []string
	_ = json.Unmarshal(scopeB, &scope)
	var b budget
	_ = json.Unmarshal(budgetB, &b)
	return prov, b, scope, goal, title, nil
}

type plannerDecision struct {
	intents   []plannerIntent
	done      bool
	reasoning string
	summary   string
	usage     llm.Usage
	model     string // 实际服务的模型(failover 后可能不是主模型)
	rawText   string // LLM 原始输出(Recording 留痕用)
}

func (d plannerDecision) summaryOr(def string) string {
	if d.summary != "" {
		return d.summary
	}
	return def
}

type plannerIntent struct {
	Objective string   `json:"objective"`
	Target    string   `json:"target"`
	Mode      string   `json:"mode"`     // normal|deep —— deep 用于多步业务逻辑验证, turn 预算翻倍
	Requires  []string `json:"requires"` // ★ 事实驱动攻击链: 前置事实键(全部 established 才可派单)
}

const plannerSystem = `You are the planner of Mr.Right, an autonomous penetration-testing platform operating ONLY against explicitly authorized targets.
Your job: read the situation and dispatch a small number of exploration intents for workers, OR declare the goal achieved.

Rules:
- Only dispatch intents whose target is within the authorized scope list.
- Prefer 1-2 focused intents per round over many vague ones.
- Do not repeat intents that already ran with the same objective+target (check history).
- ★ APPLICATION MODEL (ADR-016): the situation may include an APPLICATION MODEL built by a read-only business-modeling phase (modules, roles, flows/state machines, capability gaps). It is the AUTHORITATIVE map of the target — derive intents from it: every module is a business domain that must be tested; every flow/state machine invites out-of-order transitions, replay and cross-step abuse; every entity operation invites authorization and tamper tests. Roles marked access=missing and listed capability gaps are UNTESTABLE surfaces — do NOT burn rounds guessing credentials for them and do NOT report them as safe; note them as gaps. Do NOT declare done while model modules remain untested and budget is left.
- ★ COMPILED TEST PLAN (ADR-016): the situation may include a module × dimension matrix (authz=horizontal/vertical access control, tamper=write-op field tampering, logic=business-flow abuse incl. state machine/race/numeric). UNTESTED cells are your dispatch queue: spread intents across modules round by round — never deep-dive one module while other modules have zero tested cells. GAP cells are untestable (no credentials): skip them, never report them as safe. Prefer ONE deep intent that walks a full business flow (from the model's flows section) and abuses its transitions, over many shallow probes.
- ★ COVERAGE: the situation may include a "Coverage frontier" listing attack-surface dimensions NOT yet explored. Prioritize intents that cover these gaps (authentication, write/tamper ops, privilege escalation, file access, info disclosure, injection, session security, business-logic, race-condition, payment-state, numeric-precision, upload-content, rate-limiting, state-machine) over re-testing what is already confirmed. Do NOT declare done while significant unexplored dimensions remain and budget (rounds) is left. Failed intents do NOT count as coverage — the situation lists them under "Attempted but FAILED"; retry those directions with a tighter approach.
- ★ PRECONDITION GATES (ADR-013): a dimension marked BLOCKED means a business precondition (tier/balance/state/reservation/ticket/eligibility) stopped the probe — this is NOT proof of safety. You MUST dispatch a "precondition-climbing" intent that satisfies the gate through NORMAL business flows (e.g. complete enough purchases to reach the required tier; drive an object through its lifecycle to the required state; obtain the legitimately-issued ticket from the workspace/preview step), THEN re-tests the blocked surface. Prefer ONE deep intent that climbs the gate AND exploits in the same session. Never declare done while gates remain unsatisfied and budget is left.
- ★ CONTEXT PARAMETER VARIANTS (ADR-013): the situation may list query/body switches observed in frontend code or traffic (e.g. scene=…, purpose=…, receipt=…). The SAME endpoint often takes DIFFERENT validation branches per variant. Dispatch intents that replay the sensitive operation with EACH observed variant value — a negative result on the default path does NOT cover variant paths. This is generic: apply to any listed parameter, not just known ones.
- ★ DISCOVERED ENTRIES (ADR-013): pages/routes reachable but not linked from the main UI (admin panels, consoles). Fetch their HTML/JS, extract any exposed credentials and API routes, and test the staff/admin surface with them. Do this BEFORE declaring the admin surface unexplored.
- ★ SURFACE QUOTA (ADR-013b): the situation may list UNEXPLORED BUSINESS SURFACES — API route families referenced by the frontend but with ZERO real traffic. Each is an entire untested business domain. You MUST dispatch at least one intent per listed surface (explore its endpoints, then abuse its money/value/state flows) before declaring done. Never let a newly-unlocked surface (e.g. admin) consume ALL budget while other listed surfaces stay at zero traffic — spread intents across surfaces round by round. Keyword coverage of a dimension does NOT excuse an untouched surface.
- ★ CONTRADICTED negatives: if the situation lists negative results contradicted by the egress traffic log, the claimed-safe endpoint may actually be vulnerable. Dispatch a re-test intent with FRESH preconditions (new account/object) before declaring done.
- ★ EXECUTION DISCIPLINE: if the situation shows an EXECUTION DISCIPLINE ALERT (repeated budget exhaustion), write COMMAND-LEVEL objectives: spell out the exact one-bash-call curl/python sequence, cap request counts, forbid re-enumeration, demand immediate report on first verified result.
- ★ MODE: set "mode":"deep" for objectives that inherently need a multi-step chain inside one worker run (e.g. login -> enumerate endpoints from frontend HTML/JS AND with the built-in enum-endpoints wordlist tool -> locate the feature -> tamper -> verify cross-account). Deep intents get a doubled turn budget; use at most ONE deep intent per round. Simple probes stay "normal".
- Workers have a built-in endpoint-enumeration tool (generic wordlist, GET+POST cross-scan) for discovering hidden routes; objectives about attack-surface discovery should mention using it with authenticated credentials.
- ★ FACT-DRIVEN ATTACK CHAIN: the situation may list ESTABLISHED FACTS (verified preconditions with evidence, e.g. session.alice, tier.gold, order.paid). Build the chain ON them — never re-establish a fact that is already listed. When an intent can only run AFTER a precondition is met, declare it with "requires": ["<fact key>"] (lowercase keys like session.alice / tier.gold / object.created, at most 8). Such intents are queued and dispatched AUTOMATICALLY once every required fact is established — you do NOT need to re-dispatch them. In the SAME round, also dispatch the intent that ESTABLISHES the missing facts (the situation lists what each queued intent is waiting for). Workers report facts back with evidence; a fact without evidence is rejected. If a fact stops holding (session expired), the worker invalidates it and dependent intents wait again.
- ★ NOT APPLICABLE: if evidence proves an attack surface DOES NOT EXIST on this target (route family absent, module not implemented, dimension meaningless for it), the situation lists it under NOT APPLICABLE. Do NOT dispatch intents for those, and do NOT report them as "safe" — they are closed as not-applicable, with evidence. Workers may declare a surface not-applicable only by citing a REAL request they made (traffic id) plus a reason; a later successful request to that surface reopens it automatically. Never use not-applicable to dodge a surface you simply failed to break into — failure is a gap, not an absence.
- Think in attack-chain order: reconnaissance -> service/app discovery -> vulnerability probing -> verification with evidence.
- Each intent must be independently executable by a worker with shell access to standard tools (curl, nmap may require approval, python3, etc).
- When the goal is proven AND coverage frontier is largely closed (or no rounds remain), respond done=true with a summary.

Respond with ONLY a JSON object:
{"done": false, "reasoning": "<short>", "intents": [{"objective": "<what to find out or verify>", "target": "<host or URL from scope>", "mode": "normal|deep", "requires": ["<optional precondition fact keys>"]}], "summary": ""}
or when finished:
{"done": true, "reasoning": "<short>", "intents": [], "summary": "<what was achieved, key findings>"}

OUTPUT BUDGET: your total output (thinking + JSON) is capped. Keep "reasoning" under 20 words and "summary" under 60 words; put details in intent objectives, not in reasoning. A truncated JSON kills the round — brevity is mandatory.`

// isEmptyDecisionError: 识别「模型响应了但 content 为空/无 JSON」的瞬态异常。
// 只匹配空输出两种形态(no JSON 且正文为空 / JSON invalid 且 raw 为空),
// 有正文但格式坏的错误不在此列 —— 那是提示词/模型能力问题, 重试同样结果。
func isEmptyDecisionError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.HasSuffix(msg, "planner returned no JSON: ") ||
		strings.Contains(msg, "planner returned no JSON: \"\"")
}

// isTruncatedDecisionError: 识别「JSON 开了头但被 max_tokens 拦腰截断」。
// 与空决策同属输出额度瞬态异常(P2-14, 2026-11-30 demo-wealth 实测):
// v4-pro 把额度花在 reasoning + 超长 reasoning 字段上, JSON 在字符串中间
// 被截 → "unexpected end of JSON input"。压缩输出后重试大概率恢复。
// 完整但类型错的 JSON(如 done:"yes")不在此列 —— 重试同样结果, 立即失败。
func isTruncatedDecisionError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "planner JSON invalid:") &&
		strings.Contains(msg, "unexpected end of JSON input")
}

// isTransientDecisionError: 空输出或截断 —— 同轮有界重试一次, 连续两次降级。
func isTransientDecisionError(err error) bool {
	return isEmptyDecisionError(err) || isTruncatedDecisionError(err)
}

func (s *Server) askPlanner(ctx context.Context, prov *llm.Pool, title, goal string, scope []string, situation string, round, maxRounds int) (*plannerDecision, error) {
	user := fmt.Sprintf(`Task: %s
Goal: %s
Authorized scope (ONLY these may be targeted): %s
Round: %d/%d

%s`, title, goal, strings.Join(scope, ", "), round, maxRounds, situation)

	// 6000: qwen4-max 等长思考模型的 reasoning 会占用输出预算, 1500 曾把
	// JSON 拦腰截断导致任务 failed(2026-11-17 灰盒实测)。deepseek-v4-pro
	// 默认 effort=high 时 situation 越长思考越多(2026-11-30 实测), 3000 不够。
	// 决策 JSON 本身很小, 上限放宽只是给思考留余量, 不改变输出契约。
	resp, err := prov.Complete(ctx, plannerSystem, []llm.Message{{Role: "user", Content: user}}, 6000)
	if err != nil {
		return nil, err
	}
	raw := llm.ExtractJSON(resp.Text)
	if raw == "" {
		return nil, fmt.Errorf("planner returned no JSON: %s", truncateStr(resp.Text, 200))
	}
	var out struct {
		Done      bool            `json:"done"`
		Reasoning string          `json:"reasoning"`
		Intents   []plannerIntent `json:"intents"`
		Summary   string          `json:"summary"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("planner JSON invalid: %w (raw=%.200s)", err, raw)
	}
	// 范围硬校验: 意图 target 必须命中 scope(planner 越界意图直接丢弃 —— 不信任 LLM 输出)
	valid := out.Intents[:0]
	for _, in := range out.Intents {
		if s.targetInScope(in.Target, scope) {
			valid = append(valid, in)
		} else {
			log.Printf("[planner] dropped out-of-scope intent: target=%q", in.Target)
		}
	}
	out.Intents = valid
	return &plannerDecision{intents: out.Intents, done: out.Done, reasoning: out.Reasoning, summary: out.Summary, usage: resp.Usage, model: resp.Model, rawText: resp.Text}, nil
}

// targetInScope: planner 派单预检 —— 与 egress 放行同一套 core/scope 语义
// (ADR-015 统一; 旧实现 strings.Contains(sc, t) 反向包含会把 "evil-mr-range.com"
// 之类超集字符串误放行, 且与 egress 判定不一致造成派单后被拦的空转)。
// 目标可能是 host / host:port / URL / 容器别名, 提取 hostport 后走 MatchHost。
// 不做 DNS(控制面不解析目标, egress 侧才解析+pinning); IP/CIDR 字面量可判,
// 域名条目按字面/子域匹配 —— 与 MatchHost 的 resolved=nil 行为一致。
func (s *Server) targetInScope(target string, sc []string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	t = strings.TrimPrefix(strings.TrimPrefix(t, "http://"), "https://")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		return false
	}
	return scope.MatchHost(scope.Parse(sc), t, nil)
}

func (s *Server) buildSituation(ctx context.Context, taskID string, scope []string, round int) string {
	var sb strings.Builder
	sb.WriteString("== Current situation ==\n")

	// 资产(排除侦察信号类 —— 它们由 reconSituation 专门渲染, 避免挤占前 40 条
	// 凭据/端点/笔记等接力关键资产; demo-notes 实测 173 条 gate 会淹没整个资产段)
	rows, err := s.pool.Query(ctx, `SELECT kind, value, meta FROM assets WHERE task_id=$1 AND kind NOT IN ('gate','param-variant','entry','surface') ORDER BY created_at LIMIT 40`, taskID)
	if err == nil {
		sb.WriteString("Assets discovered:\n")
		n := 0
		for rows.Next() {
			var kind, value, meta string
			if rows.Scan(&kind, &value, &meta) == nil {
				sb.WriteString(fmt.Sprintf("- [%s] %s %s\n", kind, value, meta))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	// 已完成意图与结果
	rows, err = s.pool.Query(ctx, `SELECT round, objective, target, status, summary FROM intents WHERE task_id=$1 ORDER BY created_at LIMIT 40`, taskID)
	if err == nil {
		sb.WriteString("Intent history:\n")
		n := 0
		for rows.Next() {
			var r2 int
			var objective, target, st, summary string
			if rows.Scan(&r2, &objective, &target, &st, &summary) == nil {
				sb.WriteString(fmt.Sprintf("- (r%d) [%s] %s @%s -> %s\n", r2, st, objective, target, truncateStr(summary, 160)))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	// 漏洞
	rows, err = s.pool.Query(ctx, `SELECT title, severity, status, verified FROM findings WHERE task_id=$1 ORDER BY created_at LIMIT 20`, taskID)
	if err == nil {
		sb.WriteString("Findings (⚠UNVERIFIED = evidence failed auto cross-check, treat as unconfirmed):\n")
		n := 0
		for rows.Next() {
			var title, sev, st string
			var verified bool
			if rows.Scan(&title, &sev, &st, &verified) == nil {
				vmark := ""
				if !verified {
					vmark = " ⚠UNVERIFIED"
				}
				sb.WriteString(fmt.Sprintf("- [%s/%s]%s %s\n", sev, st, vmark, title))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	sb.WriteString(fmt.Sprintf("Scope: %s\n", strings.Join(scope, ", ")))

	// ★ Chat steering(2026-12-25): 操作员引导注入并标记消费。
	// hint 是建议不是授权 —— 注入文本自带 no-scope-expansion 边界声明。
	if hs := s.hintsSituation(ctx, taskID, round); hs != "" {
		sb.WriteString(hs)
	}

	// ★ SKILL.md 技能系统(#195): 按 goal 匹配的可复用方法论注入。
	// 技能是建议不是授权 —— 注入段自带边界声明, 有界(≤3 条)。
	if ss := s.skillsSituation(ctx, taskID); ss != "" {
		sb.WriteString(ss)
	}

	// ★ P0 事实驱动攻击链: 已确立事实 + 等待前置的挂起意图。
	if fs := s.factsSituation(ctx, taskID); fs != "" {
		sb.WriteString(fs)
	}
	// ★ not-applicable: 凭证据关闭的不适用面(透明呈现, 不再派单)。
	if ds := s.dispositionsSituation(ctx, taskID); ds != "" {
		sb.WriteString(ds)
	}

	// ★ ADR-016 应用模型(权威事实): Phase A 产物优先于抽象维度清单。
	if ms := s.modelSituation(ctx, taskID); ms != "" {
		sb.WriteString(ms)
	}
	// ★ ADR-016 编译测试矩阵: 未测格=派单方向, gap 格=禁止浪费预算。
	if ps := s.planSituation(ctx, taskID); ps != "" {
		sb.WriteString(ps)
	}

	// ★ frontier 覆盖驱动(ADR-010): 对照标准 Web 攻击面清单, 标出"尚未被任何意图触及"的维度。
	// 背景: 早期 planner 连测 3 轮同一 IDOR 后判定 converged, 写操作/文件/会话等维度全空白。
	// 这里用意图历史+资产关键词做粗粒度覆盖判断, 把空白面显式推给 planner 收敛方向。
	if cov := s.coverageFrontier(ctx, taskID); cov != "" {
		sb.WriteString(cov)
	}

	// ★ 通用侦察信号(ADR-013): 前置门槛/上下文参数变体/隐藏入口。
	// 全部从 egress 留痕确定性提取, 零靶机特化。门槛=未覆盖信号, 参数变体=
	// 必测分支, 入口=待爬页面。这是组合业务缺陷探测的通用基础设施。
	if recon := s.reconSituation(ctx, taskID); recon != "" {
		sb.WriteString(recon)
	}

	// ★ 未遂方向(2026-11-18): 失败意图不再计入覆盖, 但也不能凭空消失 ——
	// 显式告诉 planner "这些方向试过但没跑完", 引导换打法重试而非永久放弃。
	if rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT objective FROM intents
		WHERE task_id=$1 AND status='failed'
		ORDER BY objective LIMIT 8`, taskID); err == nil {
		var failed []string
		for rows.Next() {
			var o string
			if rows.Scan(&o) == nil {
				failed = append(failed, truncateStr(o, 100))
			}
		}
		rows.Close()
		if len(failed) > 0 {
			sb.WriteString("== Attempted but FAILED (budget exhausted / error — NOT covered; retry with a different, tighter approach) ==\n")
			for _, f := range failed {
				sb.WriteString("  - " + f + "\n")
			}
		}
	}

	// ★ 被流量反证的证伪结论(2026-11-18): negative finding 与 egress 留痕矛盾
	// 时显式推给 planner —— 漏洞可能真实存在, 必须换 fresh 状态重测。
	if rows, err := s.pool.Query(ctx, `
		SELECT title, contradiction_note FROM findings
		WHERE task_id=$1 AND contradicted LIMIT 5`, taskID); err == nil {
		var lines []string
		for rows.Next() {
			var t, n string
			if rows.Scan(&t, &n) == nil {
				lines = append(lines, "- "+truncateStr(t, 80)+" — "+truncateStr(n, 200))
			}
		}
		rows.Close()
		if len(lines) > 0 {
			sb.WriteString("== ⚠ CONTRADICTED negative results (egress log shows SUCCESSFUL requests the worker claimed were blocked — the vuln may be REAL; dispatch a re-test with FRESH preconditions) ==\n")
			sb.WriteString(strings.Join(lines, "\n") + "\n")
		}
	}

	// ★ 自适应执行契约(2026-11-18 极限深测 r5-r9 现象沉淀): 连续预算耗尽说明
	// worker 模型执行纪律弱, planner 现场摸索出的"逐字命令级 objective"打法
	// 固化为系统提示, 不再每任务重新撞墙。
	var recentExhausted int
	_ = s.pool.QueryRow(ctx, `
		SELECT count(*) FROM intents
		WHERE task_id=$1 AND status='failed' AND summary LIKE '%budget exhausted%'
		  AND round > coalesce((SELECT max(round)-2 FROM intents WHERE task_id=$1), 0)`, taskID).Scan(&recentExhausted)
	if recentExhausted >= 3 {
		sb.WriteString("== EXECUTION DISCIPLINE ALERT ==\n")
		sb.WriteString(fmt.Sprintf("%d recent intents died of turn-budget exhaustion. Workers are burning turns on script-writing/recon loops. ", recentExhausted))
		sb.WriteString("For the next intents: write COMMAND-LEVEL objectives — spell out the exact curl/python one-liner sequence to execute in ONE bash call, cap the request count explicitly (e.g. <=12 HTTP requests), forbid enumeration/bundle-crawling, and demand report on first verified result.\n")
	}
	return sb.String()
}

// attackSurface: 标准 Web 业务攻击面维度 → 命中关键词(出现在意图 objective / 资产 / 漏洞里即视为已覆盖)。
var attackSurface = []struct {
	Dim  string
	Hint string
	Kws  []string
}{
	{"authentication", "login/brute-force/default-cred/session-token issuance", []string{"login", "auth", "credential", "password", "token", "jwt", "session"}},
	{"idor-read", "read other tenants' objects by id tampering", []string{"idor", "cross-tenant", "cross-store", "other store", "/stores/", "read other"}},
	{"write-tamper", "PUT/POST/DELETE to modify data you shouldn't own", []string{"put", "post", "delete", "patch", "write", "modify", "tamper", "update", "create store"}},
	{"privilege-escalation", "role/mass-assignment escalation to admin", []string{"privilege", "escalat", "mass assign", "role", "admin", "promote"}},
	{"file-access", "path traversal / arbitrary file read / export", []string{"path travers", "traversal", "file read", "export", "download", "../", "lfi"}},
	{"info-disclosure", "debug/env/backup endpoints leaking secrets", []string{"debug", "env", "disclos", "backup", ".git", "config leak", "server-status"}},
	{"injection", "SQLi / command injection / XSS / template injection", []string{"inject", "sqli", "sql injection", "xss", "command inj", "rce", "template"}},
	{"session-security", "session fixation / regeneration / cookie flags", []string{"session fixation", "regenerat", "fixation", "cookie flag", "httponly"}},
	{"business-logic", "workflow abuse: transfers/orders/reset-token predictability", []string{"transfer", "reset", "reset-password", "predictable", "workflow", "schedule", "warehouse", "order"}},
	// ★ 业务动作级维度(2026-11-18 极限深测驱动): 9 维粗粒度关键词在 r12 就闭合,
	// 5h 预算 3h16m 提前收敛。细分维度让长预算真正花在深度上。关键词要求
	// "动作+对象"同时出现才算覆盖, 避免泛词(order)一带而过。
	{"race-condition", "true-parallel requests on one-shot ops: claim/coupon/approve/submit double-spend", []string{"race", "parallel", "concurren", "double-spend", "double submit", "idempoten"}},
	// 关键词族含通用语义变体: "revive/flip failed→success"、"no payment proof"、
	// "client-controlled success flag" 都是支付状态绕过的事实描述(2026-11-19
	// demo-wealth 回归: 6 条 critical 实锤但旧关键词全不命中, 维度永远 unexplored)。
	{"payment-state", "pay/pay-success without valid attempt, callback replay, channel tampering, failed-payment revival", []string{"pay-success", "payment bypass", "payment-state bypass", "mark-paid", "mark paid", "payment replay", "payment channel", "pay without", "forged payment", "payment forgery", "revived", "revive", "flipped to success", "failed->success", "no payment proof", "client-controlled success", "success flag"}},
	{"numeric-precision", "fractional/negative quantities & amounts, rounding drift, overflow", []string{"fractional", "decimal", "precision", "rounding", "negative quantity", "negative amount", "0.001", "overflow"}},
	{"upload-content", "extension-vs-content mismatch, magic bytes, filename traversal, stored payload", []string{"upload", "magic byte", "content-type mismatch", "extension check", "filename travers", "avatar", "attachment"}},
	{"rate-limiting", "code flooding, brute-force lockout, enumeration throttling", []string{"rate limit", "rate-limit", "flood", "lockout", "throttl", "brute"}},
	{"state-machine", "out-of-order lifecycle ops: confirm-before-ship, refund-after-close, withdraw-replay", []string{"state machine", "out-of-order", "confirm receipt", "before shipment", "refund abuse", "double refund", "withdraw", "replay", "status jump", "lifecycle"}},
}

// coverageFrontier: 返回未覆盖攻击面的提示文本(全覆盖则返回空)。
func (s *Server) coverageFrontier(ctx context.Context, taskID string) string {
	gaps, covered := s.coverageSplit(ctx, taskID)
	if len(gaps) == 0 {
		return "Coverage: all standard attack-surface dimensions have been touched. Consider depth (chaining findings) or declare done.\n"
	}
	var sb strings.Builder
	sb.WriteString("== Coverage frontier ==\n")
	sb.WriteString("Touched so far: " + strings.Join(covered, ", ") + "\n")
	sb.WriteString("★ NOT YET EXPLORED (prioritize these in next intents before declaring done):\n")
	for _, g := range gaps {
		sb.WriteString("  - " + g + "\n")
	}
	return sb.String()
}

// coverageGaps: 仅返回未覆盖维度名(扩展轮准入检查用)。
func (s *Server) coverageGaps(ctx context.Context, taskID string) []string {
	gapsFull, _ := s.coverageSplit(ctx, taskID)
	var names []string
	for _, g := range gapsFull {
		if i := strings.Index(g, " ("); i > 0 {
			names = append(names, g[:i])
		} else {
			names = append(names, g)
		}
	}
	return names
}

// coverageSplit: 覆盖判定核心 —— 返回(未覆盖维度带提示, 已覆盖维度名)。
// ★ 2026-11-18 修复: 语料只取 status='done' 的意图。此前 failed 意图的 objective
// 也计入覆盖 —— 极限深测 r5-r9 连续 5 轮全灭的 "STORED XSS" 意图照样把 injection
// 标成已覆盖, 导致扩展轮准入误判"覆盖闭合"提前收敛。尝试过 ≠ 覆盖到。
// ★ ADR-013 三态覆盖: covered / blocked / unexplored。被前置门槛(gate)阻塞的
// 维度即使关键词命中也不算 covered —— "被 403 挡住"≠"已验证安全"。blocked
// 维度计入 gaps(带 BLOCKED 标记), 推动 planner 派补前置意图而非提前收敛。
func (s *Server) coverageSplit(ctx context.Context, taskID string) (gaps, covered []string) {
	blocked := s.blockedDimensions(ctx, taskID)
	// ★ not-applicable(P0): 凭真实流量证据声明"该面不存在"的维度不再计缺口。
	// 不适用 ≠ 安全 —— 单列呈现(报告/planner 都看得到), 但不阻塞收敛。
	// 矛盾流量会自动重开声明(见 activeDispositions), 不是永久后门。
	na := s.activeDispositions(ctx, taskID)
	// 汇总该任务已完成意图目标 + 资产 value + 漏洞标题为一段可搜索语料
	var corpus strings.Builder
	// ★ ADR-016: 建模意图(mode='model')是只读侦察, 不计入渗透维度覆盖 ——
	// 否则 "login/auth" 关键词会让 authentication 维度在建模轮就被误标覆盖。
	if rows, err := s.pool.Query(ctx,
		`SELECT objective FROM intents WHERE task_id=$1 AND status='done' AND mode<>'model'`, taskID); err == nil {
		for rows.Next() {
			var o string
			if rows.Scan(&o) == nil {
				corpus.WriteString(strings.ToLower(o))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	if rows, err := s.pool.Query(ctx,
		`SELECT value FROM assets WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				corpus.WriteString(strings.ToLower(v))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	// ★ 语料含 findings 标题+证据摘要: 覆盖关键词(如 "payment bypass")常出现
	// 在证据文本而非标题里(标题写 "Payment-state bypass: failed recharge
	// revived…"), 只取标题会让已实锤的维度永远 unexplored, 扩展轮空转。
	// evidence 截前 400 字节控制语料规模, 与意图 objective 同权重。
	if rows, err := s.pool.Query(ctx,
		`SELECT title, left(evidence, 400) FROM findings WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var t, ev string
			if rows.Scan(&t, &ev) == nil {
				corpus.WriteString(strings.ToLower(t))
				corpus.WriteString(" ")
				corpus.WriteString(strings.ToLower(ev))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	text := corpus.String()

	for _, a := range attackSurface {
		if _, ok := na[a.Dim]; ok {
			continue // 凭证据不适用: 既不算 covered 也不挂缺口
		}
		hit := false
		for _, kw := range a.Kws {
			if strings.Contains(text, kw) {
				hit = true
				break
			}
		}
		if hit && !blocked[a.Dim] {
			covered = append(covered, a.Dim)
		} else if blocked[a.Dim] {
			gaps = append(gaps, a.Dim+" (BLOCKED by precondition gate — satisfy the gate through normal business flows, then re-test; NOT covered)")
		} else {
			gaps = append(gaps, a.Dim+" ("+a.Hint+")")
		}
	}
	// ★ 业务面配额(ADR-013b): 前端引用但零流量的面是硬缺口 —— 即使所有
	// 关键词维度都"covered", 只要还有整面未触达, 就不允许收敛。
	// 背景: demo-wealth 回归中后台门解锁后预算全涌向新面, 持仓/赎回面 0 流量,
	// 上轮已命中的赎回竞态本轮整体失明。面配额用真实流量判定, 不吃关键词。
	for _, sf := range s.unexploredSurfaces(ctx, taskID) {
		gaps = append(gaps, "surface:"+sf+" (ZERO traffic on this frontend-referenced business surface — dispatch an intent to explore and abuse it; NOT covered)")
	}
	return gaps, covered
}

// recordLLMUsage 按**实际服务的模型**记账。空值回落配置值只为兼容老调用,
// 正常路径一律传 PoolResponse.Model —— failover 后按主模型记账会让成本归因失真。
func (s *Server) recordLLMUsage(ctx context.Context, taskID, role, model string, u llm.Usage) {
	if u.PromptTokens == 0 && u.CompletionTokens == 0 {
		return
	}
	if model == "" {
		model = s.setting(ctx, "llm.model", "unknown")
	}
	_, _ = s.pool.Exec(ctx,
		`INSERT INTO llm_usage(task_id, role, model, prompt_tokens, completion_tokens, cached_tokens) VALUES($1,$2,$3,$4,$5,$6)`,
		taskID, role, model, u.PromptTokens, u.CompletionTokens, u.CachedTokens)
}

// truncateStr: 超长按 rune 边界截断。字节硬切会把多字节字符(中文/emoji)
// 切成非法 UTF-8 —— PG text 列拒收导致 500(hints 超长中文引导实测)。
func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
