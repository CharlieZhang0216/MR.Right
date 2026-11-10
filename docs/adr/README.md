# MR.Right 架构决策记录（ADR）

本目录记录 MR.Right 的关键架构决策。格式参考 Michael Nygard ADR。
架构级决策（ADR-001~007）源自《系统架构设计》文档；开发级决策（DR-101~108）源自《工程交付手册》。
本文件记录 **Phase 0 实际落地** 的决策与偏差。

---

## ADR-001 · 控制面与执行面物理分离

**状态**：已采纳（Phase 0 落地）

**背景**：参考蓝本 ARTEX 的 worker 在主进程内 fork 子进程执行 bash——控制逻辑与不可信命令执行同进程、同主机、同文件系统。单用户研究工具可接受，多租户商用是致命隔离缺陷。

**决策**：
- 控制面（`cmd/server`）跑在宿主机，只做编排、治理、双图、LLM 供给代理。
- 执行面（`cmd/runner`）跑在一次性 Docker 沙箱内，领意图→执行→回传。
- 两者仅通过**内部 API**（`/api/internal/*`，`X-Internal-Token` 鉴权）通信。
- runner **不直连数据库、不持有 LLM 密钥**（经控制面 `/api/internal/llm` 代理）。

**理由**：爆炸半径收敛（沙箱逃逸触不到控制面/DB/其他租户）、独立弹性、强制出网可行、审计边界清晰。

**Phase 0 偏差**：沙箱后端用 Docker（runc），gVisor/Firecracker 留 Phase 2；网络层 deny-all 用 HTTP_PROXY 强制 + 共享网络，完整 network policy 留 Phase 2。这些偏差不破坏「控制面不执行攻击命令」的核心不变量。

**代价**：架构复杂度上升（多一层内部 API + 沙箱编排）；单任务延迟增加冷启动开销。

---

## ADR-002 · 共享内核 + 双壳

**状态**：已采纳（Phase 0 单租户=特例）

**决策**：核心逻辑（`core/`：llm、guard）与形态无关；形态差异收敛到 adapters（私有化/SaaS）。Phase 0 只做单租户（`t-default`），但 schema 每张表都带 `tenant_id` + RLS 策略已建，为多租户预留。

**理由**：一支团队一套引擎；私有化=单租户特例而非另一套代码。

**Phase 0 落地**：`tenant_id` 默认 `t-default`；RLS 策略已 ENABLE 但未 FORCE（Phase 1 切非 owner 角色 + FORCE 生效）；连接池串租户防护 Phase 1 补（见 DBA 手册 §4.2）。

---

## ADR-003 · 沙箱后端可切换

**状态**：部分采纳（Phase 0 = Docker）

**决策**：`server/sandbox.go` 封装 Docker 后端；RuntimeProvider 接口抽象留 Phase 2（gVisor/Firecracker/K8s Job）。

**Phase 0 落地**：`docker run --rm --network mrright-net --memory 1g --cpus 1.5 --pids-limit 256`，非 root 用户，一次性（`--rm` + 任务结束 `docker rm -f`）。

---

## ADR-004 · 网络层强制 egress

**状态**：已采纳（Phase 0 = HTTP_PROXY 强制 + host ACL）

**背景**：ARTEX 靠 proxyEnv 注入 HTTP_PROXY「建议」工具走代理——可被 `--noproxy`/直连绕过。

**决策**：沙箱出网唯一通道是 egress 代理（`cmd/egress`），按 host ACL（范围白名单 + 厂商黑名单）放行/拦截，全量留痕。egress **fail-closed**：拿不到规则时拒绝放行而非静默直通。

**Phase 0 落地**：
- runner 容器注入 `HTTP_PROXY=http://egress:8791`，工具（curl/wget）自动走代理。
- egress 从 server `/api/internal/rules` 拉 host 规则（30s 缓存），deny 优先。
- 厂商黑名单（.gov/.gov.cn/.edu/.edu.cn/.mil）priority=1，`toggleRule` 拒绝禁用。
- **偏差**：Phase 0 靠 HTTP_PROXY 环境变量强制，非网络层 iptables 劫持——理论上工具可绕过（不走代理直连）。Phase 2 用 network policy + 透明劫持补强。当前缓解：共享网络内除 egress 外无其他出网路由目标，且 runner 不主动绕过。

---

## ADR-005 · PostgreSQL RLS 作为租户隔离最后闸

**状态**：已建策略，Phase 1 强制生效

**决策**：所有业务表 `tenant_id` + RLS 策略 `USING (tenant_id = current_setting('app.tenant_id', true))`。

**Phase 0 落地**：schema.sql 已 ENABLE RLS + 建策略；但 Phase 0 单租户且用 owner 连接（绕过 RLS），故策略未实际拦截。Phase 1 切非 owner 应用角色 + FORCE ROW LEVEL SECURITY 生效，并补连接池串租户防护。

---

## ADR-006 · LLM provider 装饰器链 + 模型可插拔

**状态**：部分采纳（Phase 0 = 单 provider + 重试）

**决策**：`core/llm` OpenAI 兼容 Provider + 重试。装饰器链（retry→rec→meter→pool）Phase 0 只实现 retry；pool/rec/meter 留 Phase 1。

**Phase 0 落地**：密钥只存控制面（settings 表），runner 经 `/api/internal/llm` 代理调用——即使沙箱被攻陷也拿不到密钥。

---

## ADR-007 · 双图模型 + 全量留痕

**状态**：简化采纳（Phase 0）

**决策**：继承双图（资产图×探索图×锚点）。Phase 0 简化：资产表（assets）+ 意图/漏洞表（intents/findings）+ 活动流（activity），未拆出完整探索图节点/边/锚点三表（Phase 1 按 DBA 手册 §2 补全）。

**Phase 0 落地**：assets 带 `dedup_key` UNIQUE 约束（并发写回去重）；activity 每步留痕 + SSE 实时推送；traffic 表记录 egress 全量出网（含 denied）。

---

## Phase 0 已知偏差与技术债（Phase 1+ 偿还）

| 项 | Phase 0 现状 | 目标 | 偿还阶段 |
|---|---|---|---|
| 沙箱网络隔离 | HTTP_PROXY 强制（可理论绕过） | iptables 透明劫持 + network policy deny-all | Phase 2 |
| RLS 强制 | 策略已建，owner 连接绕过 | 非 owner 角色 + FORCE | Phase 1 |
| 多租户 | 单租户 t-default | 完整 RBAC + 租户隔离测试 | Phase 1 |
| 探索图 | 简化为 assets/intents/findings | 完整双图 nodes/edges/anchors | Phase 1 |
| LLM 装饰器 | 仅 retry | pool/rec/meter 全链 | Phase 1 |
| 消息总线 | HTTP 内部 API 同步 | NATS JetStream 异步 | Phase 1 |
| MITM TLS | CONNECT 仅元数据 | 完整 TLS 解密留痕 + CA | Phase 2 |
| 审批 | 长轮询 180s | 持久化队列 + 通知联动 | Phase 1 |
