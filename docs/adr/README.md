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

**Phase 1 增补**：findings 也加 `dedup_key`（标题归一化）+ 唯一索引，冲突时 `finding_sev_rank` 取高严重度合并；findings 加 `verified` 列记录证据自检结果（见 ADR-008）。

---

## ADR-008 · 审批记忆 + 证据自检（可信自主性的两道闸）

**状态**：采纳（Phase 1）

**背景**：Phase 0 在 demo-store 实测暴露两个对称的信任问题——
1. **审批过度**：登录类 POST 每次都撞 approve 规则，106 次工具调用触发 94 次人工审批等待，预算被审批摩擦烧光（`budget exhausted`），真正该测的写操作/提权从没轮到执行。
2. **证据过信**：worker 把 LLM 的推测当证据上报，出现 CRITICAL 误报（声称「无认证访问返回 200 全量数据」，实测是 302 跳登录页）。平台「LLM 说什么就信什么」。

**决策**：
- **审批记忆**：批准是「任务级信任授予」——同任务内同规则首次人工批准后，后续同类命令自动放行，写 `decided_by='approval-memory'` 审计留痕；拒绝同样记忆，防 worker 死循环重试。
- **证据自检**：report 时，high/critical finding 的 evidence 硬断言（HTTP 状态码 / URL 路径 / 键值）必须能在**该意图实际执行过的命令输出**（ground truth）中过半命中，否则标记 `verified=false`；planner 态势中把 UNVERIFIED 显式标为「未确认」，不当已验证发现继续推理。

**理由**：两者是同一枚硬币——都在「自主性 vs 可控性」张力上重新校准。审批记忆把人工控制从「每个动作」上移到「每类动作」，既消除摩擦又不放弃治理；证据自检把信任从「LLM 自述」下移到「可复现的真实输出」，让平台对自己的结论负责。安全产品的可信度不在于报得多，而在于**报出来的每条都站得住**。

**代价与边界**：
- 审批记忆降低控制粒度 → 严格限定：**仅 approve 类记忆，deny 类永不记忆放行**（rm -rf / .gov 等硬底线每次都拦）；作用域是**单任务**不跨任务；每次自动放行都落 approvals 表可回溯。若客户要求更严粒度，可加设置项关闭记忆或改「规则+目标」二级 key。
- 证据自检可能误伤「真实但证据格式特殊」的发现 → 因此**只降级标记不丢弃**，交人工/控制面复核，宁可对真发现多一次复核，也不放过一个假高危。

**实证**：Phase 1 重跑 demo-store，审批人工干预 94→1 次；命中率 1/8→5/8；一个「JWT 密钥泄露→伪造 admin token」的 CRITICAL 被自检正确标记 UNVERIFIED（源码证伪：JWT 密钥 ≠ session 密钥，worker 把 session cookie 的 200 误当成伪造成功）。

**备选（未采纳）**：① 放宽/删除 approve 规则——牺牲治理，不可接受；② server 端重放 evidence 命令做校验——更权威但引入「控制面替执行面发起攻击请求」的新风险面，且 Phase 1 时间盒内成本高，留 Phase 2（届时结合沙箱快照重放）。

---

## Phase 0/1 已知偏差与技术债（后续偿还）

> 说明：本轮「Phase 1」按用户目标聚焦**检出率工程**（审批记忆 / 资产回喂 / 写回去重 / 证据自检 / frontier 覆盖驱动五项），即「让平台测得准、结论可信」。下表中标注 Phase 1 的多租户 / NATS / 完整双图 / RLS 强制等属**平台化基建**，尚未开工，顺延至后续里程碑——它们不影响单租户下的检出正确性，是规模化前的债务。

| 项 | 现状 | 目标 | 偿还阶段 |
|---|---|---|---|
| 沙箱网络隔离 | HTTP_PROXY 强制 + 靶场 internal 网络物理隔离（Phase 1 已对宿主机靶机根治） | iptables 透明劫持 + network policy deny-all | Phase 2 |
| 证据校验 | runner 端交叉比对实际输出（ADR-008） | server 端沙箱快照重放 evidence 命令 | Phase 2 |
| 审批 | 长轮询 180s + 任务级审批记忆（ADR-008） | 持久化队列 + 通知联动 + 可配置记忆粒度 | Phase 2 |
| RLS 强制 | 策略已建，owner 连接绕过 | 非 owner 角色 + FORCE | 平台化 |
| 多租户 | 单租户 t-default | 完整 RBAC + 租户隔离测试 | 平台化 |
| 探索图 | 简化为 assets/intents/findings（+回喂复用） | 完整双图 nodes/edges/anchors | 平台化 |
| LLM 装饰器 | 仅 retry | pool/rec/meter 全链 | 平台化 |
| 消息总线 | HTTP 内部 API 同步 | NATS JetStream 异步 | 平台化 |
| MITM TLS | CONNECT 仅元数据 | 完整 TLS 解密留痕 + CA | Phase 2 |
| 预算深度 | 固定 rounds×turns，V3/V5/V8 类深链漏洞触不到 | planner 按覆盖度动态分配预算 | Phase 2 |
