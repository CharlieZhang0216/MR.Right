// Package server: Mr.Right 控制面 —— store/认证/REST/内部API/planner/沙箱调度/SSE。
package server

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

type Config struct {
	Addr          string
	DSN           string
	DataDir       string
	InternalToken string
	EgressToken   string // Traffic ingestion only; never injected into runners.
}

type Server struct {
	cfg  Config
	pool *pgxpool.Pool

	jwtKey []byte

	mu        sync.Mutex
	planners  map[string]*plannerReg // taskID -> planner 注册句柄(指针身份, 见 planner.go)
	sandboxes map[string]string             // taskID -> runner 容器名
	// ★ 活动意图时间窗(2026-11-20 报告证据溯源): taskID -> intentID -> 开始时间。
	// runner step("worker started"/"worker finished") 维护; internalTraffic
	// 入库时把请求归属到当时正在执行的意图(并行多意图取最近开始者, 启发式)。
	activeIntents map[string]map[string]time.Time

	sseHub *SSEHub

	// notifyCtx/notifyCancel 控制通知投递后台循环的生命周期。
	notifyCtx    context.Context
	notifyCancel context.CancelFunc

	// trafficSearchBroken 是内容检索的故障注入开关(仅测试用)。
	// 检索不可用时必须显式报错而不是返回空集, 该开关让这条诚实性契约可测。
	trafficSearchBroken bool

	// skepticProxyURL: Skeptic 对照验证重放所经的 egress 代理地址
	// (MRRIGHT_SKEPTIC_PROXY, 如 http://egress:8791)。空 = 未配置,
	// 重放诚实降级 needs_human, 绝不绕过 egress 直连目标。
	skepticProxyURL string

	// sandboxRunner: 沙箱执行后端的注入点(仅测试用)。nil = 真实 docker 后端。
	// PG 契约测试要验证「意图落库/挂起/放行」的编排语义而非真起容器,
	// 与 trafficSearchBroken 同哲学: 诚实的可测性开关, 生产路径零改动。
	sandboxRunner func(ctx context.Context, taskID string, intentIDs []string, maxTurns int) error
}

func New(cfg Config) (*Server, error) {
	if err := validateInternalCredentials(cfg); err != nil {
		return nil, err
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, err
	}
	poolCfg.MaxConns = 16
	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		return nil, err
	}
	// 启动即迁移: 幂等重放 schema(等 DB ready, 最多 30s)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err := pool.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("postgres not ready: %w", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if _, err := pool.Exec(context.Background(), schemaSQL); err != nil {
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	key, err := loadOrCreateJWTKey(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg: cfg, pool: pool, jwtKey: key,
		planners:        map[string]*plannerReg{},
		sandboxes:       map[string]string{},
		activeIntents:   map[string]map[string]time.Time{},
		sseHub:          NewSSEHub(),
		skepticProxyURL: os.Getenv("MRRIGHT_SKEPTIC_PROXY"),
	}
	go s.sseHub.run()
	s.recoverOnStartup()
	// ★ P2-7: 通知投递后台循环。随进程生命周期存活, Close 时取消。
	s.notifyCtx, s.notifyCancel = context.WithCancel(context.Background())
	go s.runNotifyDispatcher(s.notifyCtx)
	return s, nil
}

// recoverOnStartup: 进程重启一致性(ADR-015b)。此前重启后:
//   - status='running' 的任务变僵尸(planner 没了), 但 scope 仍被 egress 下发;
//   - 长轮询中的 pending 审批永远停在 pending(无人置 expired);
//   - claimed/running 意图悬挂, 佐证/覆盖判定失真。
//
// 恢复策略(fail-safe, 不静默续跑):
//  1. 孤儿 running 任务 → stopped + result 标注"进程重启中断, 可 start 续跑"。
//     不自动续跑: 重启可能因配置变更/故障, 静默烧 LLM 预算不可接受;
//     用户 start 时从 intents 水位续接(resumeRound), 预算不重计。
//  2. 悬挂 pending 审批 → expired(decided_by='restart-recovery')。
//  3. claimed/running 意图 → failed(备注 restart), 不计覆盖。
//  4. 清理孤儿 mrr-* 沙箱容器(进程死了容器可能还在跑)。
func (s *Server) recoverOnStartup() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. 孤儿 running 任务
	rows, err := s.pool.Query(ctx, `SELECT id FROM tasks WHERE status='running'`)
	if err != nil {
		log.Printf("[recover] query running tasks: %v", err)
		return
	}
	var orphans []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			orphans = append(orphans, id)
		}
	}
	rows.Close()
	for _, id := range orphans {
		_, _ = s.pool.Exec(ctx, `
			UPDATE tasks SET status='stopped',
			  result='interrupted by server restart; press start to resume from round watermark',
			  updated_at=now() WHERE id=$1 AND status='running'`, id)
		s.logActivity(ctx, id, "", "system", map[string]any{
			"msg": "task marked stopped by restart recovery (start to resume)",
		})
	}

	// 2. 悬挂 pending 审批
	tag, _ := s.pool.Exec(ctx, `
		UPDATE approvals SET status='expired', decided_by='restart-recovery', decided_at=now()
		WHERE status='pending'`)

	// 2b. 超窗 pending 问答 → expired(窗口内的保留: 重启不应吃掉刚提的问题,
	// runner 续跑后仍会轮询; 超窗的与审批同策略诚实过期)。
	s.expireStaleQuestions(ctx)

	// 3. 悬挂意图
	tag2, _ := s.pool.Exec(ctx, `
		UPDATE intents SET status='failed', updated_at=now()
		WHERE status IN ('pending','claimed','running')`)

	if len(orphans) > 0 || tag.RowsAffected() > 0 || tag2.RowsAffected() > 0 {
		log.Printf("[recover] startup recovery: %d orphan tasks stopped, %d pending approvals expired, %d intents failed",
			len(orphans), tag.RowsAffected(), tag2.RowsAffected())
	}

	// 4. 孤儿沙箱容器(尽力而为, docker 不可用则跳过)
	go cleanupOrphanSandboxes()
}

func (s *Server) Close() {
	// 停止全部 planner 并回收沙箱
	s.mu.Lock()
	for id, reg := range s.planners {
		reg.cancel()
		delete(s.planners, id)
	}
	tasks := make([]string, 0, len(s.sandboxes))
	for id := range s.sandboxes {
		tasks = append(tasks, id)
	}
	s.mu.Unlock()
	for _, id := range tasks {
		s.stopSandbox(id)
	}
	if s.notifyCancel != nil {
		s.notifyCancel()
	}
	s.pool.Close()
}

func loadOrCreateJWTKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "jwt.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := randRead(b); err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return nil, err
	}
	log.Printf("[auth] generated new jwt key at %s", p)
	return b, nil
}

// ---------- 常用 store helpers ----------

func (s *Server) q(ctx context.Context, sql string, args ...any) (rows pgxRows, err error) {
	r, err := s.pool.Query(ctx, sql, args...)
	return r, err
}

func (s *Server) setting(ctx context.Context, key, def string) string {
	var v string
	if err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&v); err != nil {
		return def
	}
	return v
}

func (s *Server) setSetting(ctx context.Context, key, val string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, key, val)
	return err
}

// logActivity 写活动流并广播 SSE。
func (s *Server) logActivity(ctx context.Context, taskID, intentID, kind string, payload any) {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO activity(tenant_id, task_id, intent_id, kind, payload) VALUES('t-default',$1,$2,$3,$4)`,
		taskID, intentID, kind, mustJSON(payload))
	if err != nil {
		log.Printf("[activity] insert: %v", err)
		return
	}
	s.sseHub.publish(taskID)
}
