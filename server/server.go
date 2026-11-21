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
}

type Server struct {
	cfg  Config
	pool *pgxpool.Pool

	jwtKey []byte

	mu        sync.Mutex
	planners  map[string]context.CancelFunc // taskID -> planner 停止
	sandboxes map[string]string             // taskID -> runner 容器名
	// ★ 活动意图时间窗(2026-11-20 报告证据溯源): taskID -> intentID -> 开始时间。
	// runner step("worker started"/"worker finished") 维护; internalTraffic
	// 入库时把请求归属到当时正在执行的意图(并行多意图取最近开始者, 启发式)。
	activeIntents map[string]map[string]time.Time

	sseHub *SSEHub
}

func New(cfg Config) (*Server, error) {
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
		planners:  map[string]context.CancelFunc{},
		sandboxes: map[string]string{},
		activeIntents: map[string]map[string]time.Time{},
		sseHub:    NewSSEHub(),
	}
	go s.sseHub.run()
	return s, nil
}

func (s *Server) Close() {
	// 停止全部 planner 并回收沙箱
	s.mu.Lock()
	for id, cancel := range s.planners {
		cancel()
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
