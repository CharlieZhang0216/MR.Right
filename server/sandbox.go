package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// 沙箱调度(Phase 0: Docker 后端)。
// 架构原则(ADR-001): 控制面不在自身进程执行任何攻击命令;
// 每轮意图起一个一次性 runner 容器, 容器内 runner 经内部 API 与控制面通信,
// 所有出网流量强制经 egress 代理(HTTP_PROXY 注入 + 网络层默认路由指向代理)。

const runnerImage = "mrright-runner:latest"

func dockerAvailable() bool {
	err := exec.Command("docker", "info").Run()
	return err == nil
}

// runSandbox 起一个 runner 容器执行给定意图, 阻塞至容器结束。
func (s *Server) runSandbox(ctx context.Context, taskID string, intentIDs []string, maxTurns int) error {
	if !dockerAvailable() {
		return fmt.Errorf("docker not available")
	}

	// egress 代理: 宿主机 127.0.0.1:8791。容器内经 host.docker.internal 访问。
	egressAddr := envOr("MRRIGHT_EGRESS", "host.docker.internal:8791")
	serverAddr := envOr("MRRIGHT_SERVER_INTERNAL", "http://host.docker.internal:8790")

	name := "mrr-" + shortID(taskID)
	// 防御: 同名容器先清理
	_ = exec.Command("docker", "rm", "-f", name).Run()

	s.mu.Lock()
	s.sandboxes[taskID] = name
	s.mu.Unlock()

	// 网络: 专用 bridge, 容器默认无外网路由(仅能到 host 上的 server/egress)。
	// Phase 0 简化: 用默认 bridge + HTTP_PROXY 强制; 网络层 deny-all 在 Phase 2 用 network policy 落实。
	args := []string{
		"run", "--rm", "--name", name,
		"--add-host", "host.docker.internal:host-gateway",
		"-e", "MRRIGHT_SERVER=" + serverAddr,
		"-e", "MRRIGHT_INTERNAL_TOKEN=" + s.cfg.InternalToken,
		"-e", "MRRIGHT_TASK_ID=" + taskID,
		"-e", "MRRIGHT_INTENT_IDS=" + strings.Join(intentIDs, ","),
		"-e", "MRRIGHT_MAX_TURNS=" + fmt.Sprint(maxTurns),
		// 强制出网经 egress(工具需信任其 CA; Phase 0 靶场为 HTTP 无需 MITM CA)
		"-e", "HTTP_PROXY=http://"+egressAddr,
		"-e", "HTTPS_PROXY=http://"+egressAddr,
		"-e", "ALL_PROXY=http://"+egressAddr,
		"-e", "NO_PROXY=localhost,127.0.0.1",
		runnerImage,
	}

	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "sandbox started", "container": name, "intents": len(intentIDs),
	})

	start := time.Now()
	err := cmd.Run()
	dur := time.Since(start)

	s.mu.Lock()
	delete(s.sandboxes, taskID)
	s.mu.Unlock()

	tailOut := tailLines(stdout.String(), 20)
	tailErr := tailLines(stderr.String(), 20)
	if err != nil {
		log.Printf("[sandbox %s] runner exited with error: %v\nstderr: %s", taskID, err, tailErr)
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "sandbox exited with error", "dur_ms": dur.Milliseconds(), "stderr": tailErr,
		})
		return fmt.Errorf("runner failed: %w", err)
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "sandbox finished", "dur_ms": dur.Milliseconds(), "stdout_tail": tailOut,
	})
	return nil
}

func (s *Server) stopSandbox(taskID string) {
	s.mu.Lock()
	name, ok := s.sandboxes[taskID]
	delete(s.sandboxes, taskID)
	s.mu.Unlock()
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func shortID(id string) string {
	id = strings.ReplaceAll(id, "-", "")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
