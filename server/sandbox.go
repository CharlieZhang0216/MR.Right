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

// 沙箱调度(Docker 后端)。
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
	if s.sandboxRunner != nil { // 测试注入点: 编排语义可离线验证, 生产恒 nil
		return s.sandboxRunner(ctx, taskID, intentIDs, maxTurns)
	}
	if !dockerAvailable() {
		return fmt.Errorf("docker not available")
	}

	// 网络拓扑(网络层强制, ADR-004; 外网目标扫描的安全地基):
	//   runner 只加入 mrright-runner-net(internal) —— 该网络里只有 runner 与 egress。
	//   internal ⇒ 无 NAT: runner 直连公网/靶场/宿主 host-gateway 物理不可达,
	//   --noproxy 必然失败。唯一通路:
	//     · 攻击流量 → egress HTTP 代理(:8791) / SOCKS5(:1080), 受 scope ACL fail-closed 约束
	//     · 控制面 API → egress TCP 中继(:8792 → 宿主 :8790)
	// - runner 访问控制面 server 经 egress 中继(internal 网无法直达宿主)。
	egressAddr := envOr("MRRIGHT_EGRESS", "egress:8791")
	// socks5h = 远程 DNS 解析(沙箱在 internal 网无法本地解析目标域名, 必须由 egress 代解析)
	socksAddr := envOr("MRRIGHT_SOCKS", "socks5h://egress:1080")
	relayAddr := envOr("MRRIGHT_RELAY", "http://egress:8792")
	serverAddr := envOr("MRRIGHT_SERVER_INTERNAL", relayAddr)
	network := envOr("MRRIGHT_NET", "mrright-runner-net")

	// ★ ADR-015: 数据面代理凭据 = taskID:internalToken。egress 据此把放行
	// 决策收敛到该任务自己的 scope(消除并发任务并集互扩), 留痕归属也精确化。
	// curl/wget/python-requests 读带凭据的 *_PROXY 自动发 Proxy-Authorization;
	// SOCKS5 走 RFC1929 user/pass(runner setupProxychains 同步生成认证配置)。
	cred := taskID + ":" + s.cfg.InternalToken
	httpProxy := "http://" + cred + "@" + egressAddr
	socksCred := injectSocksCred(socksAddr, cred)

	name := "mrr-" + shortID(taskID)
	// 防御: 同名容器先清理
	_ = exec.Command("docker", "rm", "-f", name).Run()

	// ★ 资源随并行意图数缩放(2026-11-18 真并行改造): runner 内每意图一个
	// goroutine 并发跑 bash, 原 1.5 CPU / 256 pids 是单 worker 配额,
	// 并行后竞态测试(python threading/xargs -P)会被 pids-limit 掐死。
	n := len(intentIDs)
	if n < 1 {
		n = 1
	}
	cpus := 1.5 * float64(n)
	if cpus > 4 {
		cpus = 4
	}
	memGB := n
	if memGB > 2 {
		memGB = 2
	}
	pids := 256 * n
	if pids > 1024 {
		pids = 1024
	}

	s.mu.Lock()
	if s.sandboxes == nil { // 极简构造的 Server(测试夹具)也要安全
		s.sandboxes = map[string]string{}
	}
	s.sandboxes[taskID] = name
	s.mu.Unlock()

	args := []string{
		"run", "--rm", "--name", name,
		"--network", network,
		"--add-host", "host.docker.internal:host-gateway",
		// 资源限制(架构版 §5.3): 防单沙箱拖垮宿主; 配额随并行意图数缩放
		"--memory", fmt.Sprintf("%dg", memGB), "--cpus", fmt.Sprintf("%.1f", cpus), "--pids-limit", fmt.Sprint(pids),
		"-e", "MRRIGHT_SERVER=" + serverAddr,
		"-e", "MRRIGHT_INTERNAL_TOKEN=" + s.cfg.InternalToken,
		"-e", "MRRIGHT_TASK_ID=" + taskID,
		"-e", "MRRIGHT_INTENT_IDS=" + strings.Join(intentIDs, ","),
		"-e", "MRRIGHT_MAX_TURNS=" + fmt.Sprint(maxTurns),
		// 强制出网经 egress。★ 必须同时注入小写变量: curl/wget 等工具优先读
		// 小写 http_proxy/https_proxy, 而 ~/.docker/config.json 的 proxies 配置
		// 会把宿主的 127.0.0.1:7890 之类小写代理注入容器, 不覆盖则沙箱出网全挂。
		// ★ ADR-015: 代理 URL 带 taskID:token 凭据 —— 身份即授权边界。
		"-e", "HTTP_PROXY=" + httpProxy,
		"-e", "HTTPS_PROXY=" + httpProxy,
		"-e", "ALL_PROXY=" + socksCred,
		"-e", "http_proxy=" + httpProxy,
		"-e", "https_proxy=" + httpProxy,
		"-e", "all_proxy=" + socksCred,
		// nmap 等非 HTTP 工具的 SOCKS5 代理(egress 同一套 scope ACL 与留痕)
		"-e", "MRRIGHT_SOCKS=" + socksCred,
		// runner setupProxychains 用的独立凭据字段(避免 URL 解析歧义)
		"-e", "MRRIGHT_PROXY_USER=" + taskID,
		"-e", "MRRIGHT_PROXY_PASS=" + s.cfg.InternalToken,
		"-e", "NO_PROXY=localhost,127.0.0.1,egress",
		"-e", "no_proxy=localhost,127.0.0.1,egress",
		// ★ 建模豁免的安全前提: curl 默认会读 ~/.curlrc, 其中的 url/--next/
		// 上传等指令会让"命令字面量"与真实请求不一致。把 CURL_HOME 钉到空目录
		// (镜像内已建 /etc/mrright-no-curlrc), 确定性消除该配置来源, 从而
		// 无需强制 worker 写 -q 也能按字面量判定豁免。显式 -K/--config 仍拒绝。
		"-e", "CURL_HOME=/etc/mrright-no-curlrc",
		runnerImage,
	}

	// ★ pause/drain: 沙箱执行与 planner 派单循环解耦 —— planner 被 pause
	// cancel 后, 在飞容器仍跑完写回(drain); stop/delete 经 stopSandbox 硬杀。
	// 入参 ctx 只用于启动前的日志/查询; 执行用独立超时 ctx。
	runCtx, runCancel := sandboxCtx()
	defer runCancel()
	cmd := exec.CommandContext(runCtx, "docker", args...)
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

// cleanupOrphanSandboxes: 进程重启后清理遗留 mrr-* 容器(ADR-015b)。
// 正常路径容器随 runSandbox 的 cmd.Run 结束而 --rm; 进程被 kill 时容器
// 可能还在跑 —— 它们的凭据对应任务已被 recoverOnStartup 置 stopped,
// egress 会拒绝其流量, 但容器本身仍烧资源, 这里统一回收。
func cleanupOrphanSandboxes() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-q", "--filter", "name=mrr-").Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return
	}
	ids := strings.Fields(string(out))
	args := append([]string{"rm", "-f"}, ids...)
	_ = exec.CommandContext(ctx, "docker", args...).Run()
	log.Printf("[recover] cleaned %d orphan sandbox containers", len(ids))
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

// injectSocksCred: socks5h://host:port → socks5h://user:pass@host:port。
// 已带凭据(@)的地址原样返回(幂等)。
func injectSocksCred(addr, cred string) string {
	i := strings.Index(addr, "://")
	if i < 0 || strings.Contains(addr[i+3:], "@") {
		return addr
	}
	return addr[:i+3] + cred + "@" + addr[i+3:]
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
