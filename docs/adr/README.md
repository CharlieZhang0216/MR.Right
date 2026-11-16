# Mr.Right 架构决策记录（ADR）

本目录记录 Mr.Right 的关键架构决策，格式参考 Michael Nygard ADR。
记录 **Phase 0 实际落地** 的决策与偏差。

---

## ADR-001 · 控制面与执行面物理分离

**状态**：已采纳（Phase 0 落地）

**背景**：一个天真的做法是让编排进程直接 fork 子进程执行 LLM 决定的 bash——控制逻辑与不可信命令执行同进程、同主机、同文件系统。单人研究工具尚可接受，但任何多用户/多租户场景下这都是致命隔离缺陷：一次沙箱逃逸即可触及控制面、数据库与其他租户。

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

**背景**：仅靠 proxyEnv 注入 `HTTP_PROXY`「建议」工具走代理是不可靠的——`curl --noproxy`、`nc` 直连、程序内自建 socket 都能绕过，出网管控形同虚设。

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

## ADR-009 · 双层证据校验（执行面自检 + 控制面流量佐证）

**状态**：采纳（Phase 2）

**背景**：Phase 1 的证据自检（ADR-008）是执行面自证——runner 用自己执行过的命令输出交叉校验 evidence。它拦住了 JWT 伪造误报，但有两个结构性弱点：① 执行面自证在信任模型上不彻底（runner 本身是被治理对象）；② 证据引用跨意图/跨轮次的输出时，单意图视野看不到，产生假阴性（mr-range 实测出现 verified=false 的真实发现）。

**决策**：增加控制面独立佐证层——egress 全量流量留痕是执行面**无法篡改**的 ground truth（沙箱唯一出网通路，物理记录每个请求）。任务终态后，high/critical finding 的 evidence 中 URL 路径与 traffic 表交叉核验：`corroborated=true`（有佐证）/ `false`（流量中从未出现该路径 → 幻觉硬信号）/ `NULL`（无可核验路径）。两层结果并存展示，互不覆盖。

**理由**：自主渗透产品的可信度阶梯是「LLM 自述 < 执行面自检 < 控制面独立留痕」。佐证层把最终裁判权交给控制面，且复用已有基础设施（egress 留痕本就是架构铁律 C3「结果须可举证」的产物），零额外采集成本。双层并存保留信息量：runner 自检快、语义细（能比对状态码/数据内容）；流量佐证独立、粗粒度（只能证「访问过」不能证「返回了什么」）——mr-range 实测两者互补（verified=false 但 corroborated=true 的真实发现）。

**代价与边界**：佐证只覆盖 HTTP 路径类证据，纯本地推断类 finding 保持 NULL（不妄下结论）；路径匹配含参数化放宽（`/stores/:id` vs `/stores/2` 前缀互认），存在极小概率误佐证，故 `false` 的语义是「建议人工驳回」而非自动驳回。

**实证**：Phase 2 双靶场回归，demo-store 5/5 高危 corroborated=true、mr-range 全部有路径的高危 corroborated=true，0 条流量不符；demo-store 6/8（V8 靠 deep 模式检出），mr-range 6/6 满分（Phase 0 基线 3/6）。

**备选（未采纳）**：① server 端重放 evidence 命令做权威校验——最彻底，但控制面替执行面发起攻击请求引入新风险面，且需解决重放环境一致性（靶场状态可能已变），留待有沙箱快照机制后评估；② 只做佐证不做自检——丢失语义级校验能力，粗粒度不够。

---

## ADR-010 · deep 意图模式与动态扩展轮

**状态**：采纳（Phase 2）

**背景**：Phase 1 demo-store 漏检 V3/V5/V8 的共同模式：多步业务逻辑漏洞（登录→枚举→定位→篡改→跨账号验证）在固定 turns 预算内走不完链条，planner 被迫在「广度覆盖」与「深度验证」间二选一，Phase 1 选了广度（frontier 驱动），深度欠账。

**决策**：预算分配下沉到意图粒度。planner 为需要链式操作的意图标 `mode=deep`（每轮限一条），runner 对 deep 意图 turn 翻倍并注入通用多步方法论；`max_rounds` 用尽而覆盖 frontier 仍有空白时自动追加扩展轮（默认 +2，覆盖闭合即止）。

**理由**：广度由 frontier 驱动（Phase 1），深度由 deep 模式驱动（Phase 2），两者正交。预算翻倍只给声明需要它的意图，总预算上界仍可控（maxAllowed = max_rounds + extend_rounds）。方法论提示词只含通用打法（认证/前端提取端点/授权边界/before-after 验证），不含靶场特定信息，Evals 成绩可代表真实能力。

**代价与边界**：deep 意图耗时翻倍（demo-store 任务 ~5 分钟），交互式场景需要进度反馈（已有 SSE）；V3/V5 仍漏——前端零引用的隐蔽端点靠「读前端 JS」提取不到，属端点枚举能力缺口（字典爆破工具留 Phase 3，需受审批规则约束）。

---

## ADR-011 · 主动端点枚举（工具化 vs 纯 LLM 自主探测）

**状态**：采纳（Phase 3）

**背景**：Phase 2 复盘确认 demo-store V3（`POST /auth/reset-password`）与 V5（`/api/employees/schedule`）漏检的根因不是预算也不是方法论，而是**端点不可见**：两个路由在前端 HTML/JS 中零引用，「读前端提取端点」对其无效，LLM 的路径猜测也没覆盖。自主 agent 的攻击面发现存在系统性盲区——隐蔽端点。

**决策**：在沙箱镜像内置确定性枚举工具 `enum-endpoints`（通用字典 155 词 × 已知前缀交叉；GET 先扫 + 对 404 词 POST 补扫捕获 POST-only 路由；支持 `--token/--cookie` 带凭据枚举破解前置鉴权中间件的 401 遮蔽），worker 提示词注入使用指引。字典为通用业务词根，**不含任何靶场特定信息**。

**理由**：这是「确定性工具 + LLM 决策」的标准分工——枚举是机械劳动（几百个请求的交叉探测），LLM 做不擅长且烧预算；发现端点后的语义判断（哪些值得深测、怎么构造越权）才是 LLM 的强项。传统扫描器（nuclei/dirsearch）证明字典枚举对隐蔽路由有效；本工具与其差异在于：① 走 egress 强制留痕（每个枚举请求可审计）；② 输出面向 LLM 消费（状态码语义标注 + 鉴权中间件检测提示）；③ 受 guard/审批体系管辖而非法外工具。

**代价与边界**：字典枚举有请求量成本（数百请求/前缀），对生产目标的噪声不可忽略——因此仅对 in-scope 目标可用（egress host ACL 兜底），且未来应支持限速参数；通用字典对非常规命名（拼音/缩写路由）仍会漏，属字典演进问题；枚举可能触发目标侧 WAF/限流，Phase 3+ 可加退避。

**实证**：Phase 3 门禁回归中 worker 自主调用该工具 5 次，POST 补扫发现 `/auth/reset-password`（V3）并跟进证明 token=MD5(email)（还升级出未授权重置 admin 密码的账户接管链）；GET 扫描发现 `/api/employees/schedule`（V5）并完成双账号越权验证。demo-store 6/8→7/8，门禁 PASS。

**备选（未采纳）**：① 纯提示词引导 LLM 手写枚举循环——Phase 1/2 已证伪（烧轮次且覆盖不全）；② 集成 nuclei/ffuf 全家桶——引入大量二进制与模板维护成本，且绕过「工具输出面向 LLM 设计」的适配层，先用自研最小工具验证价值，未来可按需以 MCP/技能形式扩展。

---

## Phase 0/1/2 已知偏差与技术债（后续偿还）

> 说明：Phase 1 聚焦**检出率工程**，Phase 2 聚焦**预算深度+双层证据校验+评测体系**（ADR-009/010）。下表中多租户 / NATS / 完整双图 / RLS 强制等属**平台化基建**，尚未开工——它们不影响单租户下的检出正确性，是规模化前的债务。

| 项 | 现状 | 目标 | 偿还阶段 |
|---|---|---|---|
| 沙箱网络隔离 | HTTP_PROXY 强制 + 靶场 internal 网络物理隔离（Phase 1 已对宿主机靶机根治） | iptables 透明劫持 + network policy deny-all | Phase 4 |
| 证据校验 | ★双层已落地：runner 自检（ADR-008）+ 控制面流量佐证（ADR-009） | server 端沙箱快照重放 evidence 命令（终极形态） | Phase 4 |
| 审批 | 长轮询 180s + 任务级审批记忆 + ★粒度可配置 settings（ADR-008/Phase 2-C） | 持久化队列 + 通知联动 | Phase 4 |
| 端点枚举 | ★已落地：enum-endpoints 字典交叉 + POST 补扫 + 带凭据枚举（ADR-011），V3/V5 收复 | 字典演进 + 限速/退避 + MCP 扫描器生态 | Phase 4+ |
| 评测体系 | ★Evals 框架 + --gate 门禁 + CI 静态检查（Phase 3） | 多次运行取分布 + CI 集成 Evals(专用 runner) | Phase 4 |
| RLS 强制 | 策略已建，owner 连接绕过 | 非 owner 角色 + FORCE | 平台化 |
| 多租户 | 单租户 t-default | 完整 RBAC + 租户隔离测试 | 平台化 |
| 探索图 | 简化为 assets/intents/findings（+回喂复用+mode 标注） | 完整双图 nodes/edges/anchors | 平台化 |
| LLM 装饰器 | 仅 retry | pool/rec/meter 全链 | 平台化 |
| 消息总线 | HTTP 内部 API 同步 | NATS JetStream 异步 | 平台化 |
| MITM TLS | CONNECT 仅元数据 | 完整 TLS 解密留痕 + CA | Phase 4 |
