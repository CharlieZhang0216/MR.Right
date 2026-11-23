# Mr.Right 架构决策记录（ADR）

本目录记录 Mr.Right 的关键架构决策，格式参考 Michael Nygard ADR。
每条 ADR 保留决策当时的落地范围与已知偏差，后续演进以增补形式记录。

## 里程碑术语（Milestones）

本文档中的 `Phase N` 指内部开发里程碑，对照如下：

| 里程碑 | 主题 | 对应决策 |
|---|---|---|
| Phase 0 | 走通闭环：控制面/执行面分离、egress 强制、双图留痕、Web 控制台 | ADR-001…007 |
| Phase 1 | 检出质量工程：审批记忆、资产回喂、写回去重、证据自检、frontier 覆盖 | ADR-008 |
| Phase 2 | 预算与校验深化：deep 意图、动态扩展轮、服务端流量佐证、Evals 框架 | ADR-009/010 |
| Phase 3 | 攻击面补盲：主动端点枚举、Evals 门禁接入 CI | ADR-011 |
| （后续） | 外网授权目标：拓扑隔离、fail-closed scope、授权断言、语义去重 | ADR-012 |
| （后续） | 业务门槛感知覆盖：gate/param-variant/entry 通用侦察信号、覆盖三态、隐藏入口探测 | ADR-013 |
| （后续） | 覆盖配额与门槛生命周期：业务面配额、变体→端点共现、gate 解除与认证门分离、token 可观测 | ADR-013b/c |
| （后续） | 交付级报告：发现三分区、对症修复库、授权/成本/覆盖三段、证据溯源、脱敏导出、跨任务汇总 | ADR-014 |
| （后续） | 单团队生产化 P0：按任务独立 scope、重启一致性与轮次续跑、全栈容器化守护、DB 备份恢复 | ADR-015/015b/c/d |
| （后续） | 应用模型驱动规划：业务建模→计划编译→渗透执行两阶段范式、scope 双层语义、覆盖双口径、增量重规划 | ADR-016 |

代码注释中已不再使用 Phase 编号，统一引用 ADR 编号（稳定的工程锚点）。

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

**状态**：已采纳（拓扑级强制，见 ADR-012）

**背景**：仅靠 proxyEnv 注入 `HTTP_PROXY`「建议」工具走代理是不可靠的——`curl --noproxy`、`nc` 直连、程序内自建 socket 都能绕过，出网管控形同虚设。

**决策**：沙箱出网唯一通道是 egress 代理（`cmd/egress`），按 host ACL（范围白名单 + 厂商黑名单）放行/拦截，全量留痕。egress **fail-closed**：拿不到规则时拒绝放行而非静默直通。

**落地**：
- runner 容器注入 `HTTP_PROXY=http://egress:8791`，工具（curl/wget）自动走代理。
- egress 从 server `/api/internal/rules` 拉 host 规则（30s 缓存），deny 优先。
- 厂商黑名单（.gov/.gov.cn/.edu/.edu.cn/.mil）priority=1，`toggleRule` 拒绝禁用。
- **拓扑级强制**（原 Phase 0 偏差已偿还）：`mrright-runner-net` 设为 Docker internal 网络（无 NAT），沙箱即使显式 `--noproxy` 直连也在链路层失败——绕过在物理上不可能。egress 双挂 internal 沙箱网与普通 `mrright-egress-net`，是全系统唯一外网出口。详见 ADR-012。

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

**背景**：早期在业务逻辑靶场实测暴露两个对称的信任问题——
1. **审批过度**：登录类 POST 每次都撞 approve 规则，大量工具调用触发人工审批等待，预算被审批摩擦烧光（`budget exhausted`），真正该测的写操作/提权从没轮到执行。
2. **证据过信**：worker 把 LLM 的推测当证据上报，出现 CRITICAL 误报（声称「无认证访问返回 200 全量数据」，实测是 302 跳登录页）。平台「LLM 说什么就信什么」。

**决策**：
- **审批记忆**：批准是「任务级信任授予」——同任务内同规则首次人工批准后，后续同类命令自动放行，写 `decided_by='approval-memory'` 审计留痕；拒绝同样记忆，防 worker 死循环重试。
- **证据自检**：report 时，high/critical finding 的 evidence 硬断言（HTTP 状态码 / URL 路径 / 键值）必须能在**该意图实际执行过的命令输出**（ground truth）中过半命中，否则标记 `verified=false`；planner 态势中把 UNVERIFIED 显式标为「未确认」，不当已验证发现继续推理。

**理由**：两者是同一枚硬币——都在「自主性 vs 可控性」张力上重新校准。审批记忆把人工控制从「每个动作」上移到「每类动作」，既消除摩擦又不放弃治理；证据自检把信任从「LLM 自述」下移到「可复现的真实输出」，让平台对自己的结论负责。安全产品的可信度不在于报得多，而在于**报出来的每条都站得住**。

**代价与边界**：
- 审批记忆降低控制粒度 → 严格限定：**仅 approve 类记忆，deny 类永不记忆放行**（rm -rf / .gov 等硬底线每次都拦）；作用域是**单任务**不跨任务；每次自动放行都落 approvals 表可回溯。若客户要求更严粒度，可加设置项关闭记忆或改「规则+目标」二级 key。
- 证据自检可能误伤「真实但证据格式特殊」的发现 → 因此**只降级标记不丢弃**，交人工/控制面复核，宁可对真发现多一次复核，也不放过一个假高危。

**验证方式**：重跑同一业务逻辑靶场后，审批人工干预从「几乎每个动作」降到「每类动作一次」；一个「JWT 密钥泄露→伪造 admin token」的 CRITICAL 被自检正确标记 UNVERIFIED（源码证伪：JWT 密钥 ≠ session 密钥，worker 把 session cookie 的 200 误当成伪造成功）。

**备选（未采纳）**：① 放宽/删除 approve 规则——牺牲治理，不可接受；② server 端重放 evidence 命令做校验——更权威但引入「控制面替执行面发起攻击请求」的新风险面，且 Phase 1 时间盒内成本高，留 Phase 2（届时结合沙箱快照重放）。

---

## ADR-009 · 双层证据校验（执行面自检 + 控制面流量佐证）

**状态**：采纳（Phase 2）

**背景**：Phase 1 的证据自检（ADR-008）是执行面自证——runner 用自己执行过的命令输出交叉校验 evidence。它拦住了 JWT 伪造误报，但有两个结构性弱点：① 执行面自证在信任模型上不彻底（runner 本身是被治理对象）；② 证据引用跨意图/跨轮次的输出时，单意图视野看不到，产生假阴性（mr-range 实测出现 verified=false 的真实发现）。

**决策**：增加控制面独立佐证层——egress 全量流量留痕是执行面**无法篡改**的 ground truth（沙箱唯一出网通路，物理记录每个请求）。任务终态后，high/critical finding 的 evidence 中 URL 路径与 traffic 表交叉核验：`corroborated=true`（有佐证）/ `false`（流量中从未出现该路径 → 幻觉硬信号）/ `NULL`（无可核验路径）。两层结果并存展示，互不覆盖。

**理由**：自主渗透产品的可信度阶梯是「LLM 自述 < 执行面自检 < 控制面独立留痕」。佐证层把最终裁判权交给控制面，且复用已有基础设施（egress 留痕本就是架构铁律 C3「结果须可举证」的产物），零额外采集成本。双层并存保留信息量：runner 自检快、语义细（能比对状态码/数据内容）；流量佐证独立、粗粒度（只能证「访问过」不能证「返回了什么」）——mr-range 实测两者互补（verified=false 但 corroborated=true 的真实发现）。

**代价与边界**：佐证只覆盖 HTTP 路径类证据，纯本地推断类 finding 保持 NULL（不妄下结论）；路径匹配含参数化放宽（`/stores/:id` vs `/stores/2` 前缀互认），存在极小概率误佐证，故 `false` 的语义是「建议人工驳回」而非自动驳回。

**验证方式**：双层校验落地后，高危发现中凡 evidence 含可核验 HTTP 路径者均能与 egress 流量留痕交叉命中，流量不符（`corroborated=false`）成为幻觉的硬信号；纯本地推断类发现保持 NULL 不妄下结论。

**备选（未采纳）**：① server 端重放 evidence 命令做权威校验——最彻底，但控制面替执行面发起攻击请求引入新风险面，且需解决重放环境一致性（靶场状态可能已变），留待有沙箱快照机制后评估；② 只做佐证不做自检——丢失语义级校验能力，粗粒度不够。

---

## ADR-010 · deep 意图模式与动态扩展轮

**状态**：采纳（Phase 2）

**背景**：早期在业务逻辑靶场漏检若干漏洞的共同模式：多步业务逻辑漏洞（登录→枚举→定位→篡改→跨账号验证）在固定 turns 预算内走不完链条，planner 被迫在「广度覆盖」与「深度验证」间二选一，早期版本选了广度（frontier 驱动），深度欠账。

**决策**：预算分配下沉到意图粒度。planner 为需要链式操作的意图标 `mode=deep`（每轮限一条），runner 对 deep 意图 turn 翻倍并注入通用多步方法论；`max_rounds` 用尽而覆盖 frontier 仍有空白时自动追加扩展轮（默认 +2，覆盖闭合即止）。

**理由**：广度由 frontier 驱动（Phase 1），深度由 deep 模式驱动（Phase 2），两者正交。预算翻倍只给声明需要它的意图，总预算上界仍可控（maxAllowed = max_rounds + extend_rounds）。方法论提示词只含通用打法（认证/前端提取端点/授权边界/before-after 验证），不含靶场特定信息，Evals 成绩可代表真实能力。

**代价与边界**：deep 意图耗时翻倍，交互式场景需要进度反馈（已有 SSE）；前端零引用的隐蔽端点靠「读前端 JS」提取不到，属端点枚举能力缺口，由 ADR-011 的主动枚举工具补足（需受审批规则约束）。

---

## ADR-011 · 主动端点枚举（工具化 vs 纯 LLM 自主探测）

**状态**：采纳（Phase 3）

**背景**：复盘确认某类业务逻辑漏洞（如密码重置 `POST /auth/reset-password`、内部排班 `/api/employees/schedule`）漏检的根因不是预算也不是方法论，而是**端点不可见**：这些路由在前端 HTML/JS 中零引用，「读前端提取端点」对其无效，LLM 的路径猜测也没覆盖。自主 agent 的攻击面发现存在系统性盲区——隐蔽端点。

**决策**：在沙箱镜像内置确定性枚举工具 `enum-endpoints`（通用字典 155 词 × 已知前缀交叉；GET 先扫 + 对 404 词 POST 补扫捕获 POST-only 路由；支持 `--token/--cookie` 带凭据枚举破解前置鉴权中间件的 401 遮蔽），worker 提示词注入使用指引。字典为通用业务词根，**不含任何靶场特定信息**。

**理由**：这是「确定性工具 + LLM 决策」的标准分工——枚举是机械劳动（几百个请求的交叉探测），LLM 做不擅长且烧预算；发现端点后的语义判断（哪些值得深测、怎么构造越权）才是 LLM 的强项。传统扫描器（nuclei/dirsearch）证明字典枚举对隐蔽路由有效；本工具与其差异在于：① 走 egress 强制留痕（每个枚举请求可审计）；② 输出面向 LLM 消费（状态码语义标注 + 鉴权中间件检测提示）；③ 受 guard/审批体系管辖而非法外工具。

**代价与边界**：字典枚举有请求量成本（数百请求/前缀），对生产目标的噪声不可忽略——因此仅对 in-scope 目标可用（egress host ACL 兜底），且未来应支持限速参数；通用字典对非常规命名（拼音/缩写路由）仍会漏，属字典演进问题；枚举可能触发目标侧 WAF/限流，Phase 3+ 可加退避。

**验证方式**：门禁回归中 worker 自主调用该工具完成补扫——POST 补扫捕获 POST-only 路由（如密码重置端点）并跟进验证弱 token 派生（`token=MD5(email)`），进而升级出未授权重置密码的账户接管链；GET 扫描发现前端零引用的内部端点并完成双账号越权验证。此前不可见的攻击面被系统性纳入覆盖。

**备选（未采纳）**：① 纯提示词引导 LLM 手写枚举循环——Phase 1/2 已证伪（烧轮次且覆盖不全）；② 集成 nuclei/ffuf 全家桶——引入大量二进制与模板维护成本，且绕过「工具输出面向 LLM 设计」的适配层，先用自研最小工具验证价值，未来可按需以 MCP/技能形式扩展。

---

## ADR-012 · 外网目标扫描：拓扑隔离 + fail-closed scope 白名单 + 授权断言

**状态**：采纳

**背景**：平台此前只演示内网靶场扫描，此时 runner-net 是普通 bridge（有 NAT）——沙箱里不读 `HTTP_PROXY` 的工具（nmap、raw socket、`curl --noproxy`）可以直连公网，scope 形同虚设。开放「给一个公网 IP 就能渗透」的能力前，必须先把三个缺口补上：① 网络层绕过；② egress 无规则命中时默认 allow；③ 建任务无授权断言。

**决策**：
- **拓扑**：`runner-net`/`range-net` 均为 internal（无 NAT），新增普通 bridge `egress-net` 仅挂 egress。沙箱物理上只能到达 egress；egress 三挂成为唯一枢纽。副作用：internal 网内容器无法经 host-gateway 访问宿主，故 egress 内置 :8792 TCP 中继，runner 经中继访问控制面 API（固定转发，非开放代理）。
- **egress fail-closed scope 白名单**：新增 `GET /api/internal/scopes`（运行中任务的 scope 并集，30s 缓存）。egress 默认拒绝一切出网，仅放行命中 scope 的 host；条目语法支持域名（含子域）/IP/IP:port/CIDR。域名先解析、IP 按解析结果对 CIDR/IP 条目校验、dial 钉死已校验 IP（防 DNS rebinding）。厂商黑名单 deny 仍最优先。HTTP、CONNECT、SOCKS5/4a 三条路径共用同一判定与留痕。
- **非 HTTP 工具通道**：egress :1080 按首字节分流 SOCKS5/SOCKS4a；nmap 经 proxychains4（LD_PRELOAD 劫持 connect()）走该通道。runner 启动时解析 egress 别名生成 `/tmp/proxychains.conf`（proxychains-ng 要求首跳为数字 IP）。局限：nmap 仅 `-sT` TCP connect 扫描可被代理，`-sS/-sU` 原始套接字在沙箱内物理不可用——这是可接受的代价，connect 扫描对授权渗透足够。
- **授权断言**：scope 含外部目标（公网 IP/域名，`core/scope.IsExternal` 判定）时，建任务必须携带 `acknowledged=true`（控制台强制勾选「持有书面授权」声明），server 端二次校验拒绝绕过 UI 的请求；断言时间与授权编号落库（`tasks.acknowledged_at/authz_note`）并写 activity 审计。

**理由**：对公网目标做自主渗透，「scope 是硬边界」必须从提示词约定升级为物理事实：拓扑保证绕不过去，白名单保证只去该去的地方，授权断言保证用户为每次外网测试显式担责。三者分别对应网络层、代理层、应用层，任何单层失效都不至于失控。

**代价与边界**：scope 白名单按「运行中任务并集」生效（单任务并发假设，与 traffic 归属一致），多租户并发时需按任务隔离（技术债）；30s 缓存意味着任务停止后最长 30s 内 scope 仍有效；域名条目的授权语义是「授权该域名」而非「授权其当前解析 IP」，解析 IP 漂移由 DNS pinning 保证单请求内一致；SOCKS 通道只有 CONNECT 级留痕（目标 host:port），无应用层内容——与 HTTPS 隧道的留痕粒度一致。

---

## ADR-013 · 业务门槛感知覆盖与通用侦察信号

**状态**：已采纳（2026-11-18 两新靶机零提示灰盒复盘驱动）

**背景**：两个组合业务缺陷靶机（会员/秒杀电商 + 财富理财）零提示灰盒实测暴露系统性失守：32 个预置缺陷严格命中仅 3 个。交叉仲裁（流量×源码×planner 代码）定位四层根因，全部是平台机制问题而非模型能力：
1. **覆盖判定是关键词匹配**：`coverageSplit` 把意图 objective/资产/漏洞标题拼成语料做 `strings.Contains`，测过一次优惠券并发就把 race-condition 标 covered，等级券/积分双花/转账申购并发不再追问；"被 403 挡住"与"已验证安全"在覆盖模型里是同一状态。
2. **无业务状态机概念**：缺陷前置（银卡=完成 ¥500 订单、有效预约、失败支付票证）需要正常业务爬升，worker 撞门槛即换方向，planner 每轮开新意图从不指派"补前置"跨轮目标。
3. **上下文参数变体盲区**：`scene=`/`purpose=`/`receipt=` 这类查询/体开关明文写在前端 JS 里（信息可得），但 0 探索——同端点不同变体走不同校验分支正是组合缺陷藏身处。
4. **隐藏入口遗漏**：admin 面板不在主 UI 链接里，前端爬取永远发现不了；一个靶机靠端点枚举撞进后台，另一个连入口都没找到，后台缺陷全灭。

**决策**（全部数据驱动、零靶机特化、零额外 LLM 成本）：
- **三类侦察信号从 egress 留痕确定性提取**（`server/recon.go`，流量入库时同步执行，幂等 upsert 到既有 assets 表，不新增表/API）：
  - `gate`（前置门槛）：4xx 拒绝文案按**通用语义类别**（tier/balance/stock/state/reservation/ticket/eligibility/throttle）的多语言关键词族匹配。类别按特异性排序避免泛词抢命中。不硬编码任何具体应用业务词汇——新应用只要错误文案落入任一语义类别即被识别。
  - `param-variant`（上下文参数变体）：前端 JS/HTML 响应体 + 真实流量 query 中的参数开关（任意名字，正则提取 query 字面量/对象键值/URLSearchParams.set），过滤框架噪声键。提取"参数名+观测值+端点归属"，不预设哪个值有问题。
  - `entry`（隐藏入口）：2xx 的非 API 非静态页面路径自动入库；配套内置 `entry-probe` 工具（通用 admin/管理/调试/文档入口字典）主动探测主 UI 零链接页面。
- **覆盖三态**（`coverageSplit`）：covered / **blocked** / unexplored。gate 类别→阻塞维度映射（`gateBlocksDim`），被门槛阻塞的维度即使关键词命中也计入 gaps（带 BLOCKED 标记），扩展轮准入不再误判"覆盖闭合"。
- **planner/worker 双侧消费**：`buildSituation` 注入门槛清单（附通用爬升建议）+参数变体清单+入口清单；系统提示新增 PRECONDITION GATES / CONTEXT PARAMETER VARIANTS / DISCOVERED ENTRIES 三条规则；worker `knownContext` 回喂同类资产，deep 方法论加入 entry-probe 与变体提取步骤。worker 被明确禁止对未爬过的 gated 端点报 negative。
- **执行环境通用化**：沙箱镜像补 `python3-requests`/`python3-pip`（消除反复 ModuleNotFoundError 浪费 turn）；基础 turn 下限 12（原 8/10 装不下"爬前置+利用"长链，deep 再翻倍）；`entry-probe` 进镜像与 worker 工具说明。
- **前端资源留痕放宽**（回归实测发现的通用缺陷）：egress `maxBodyStore` 与 server `truncBody` 原为 16KB，而业务参数开关常位于 JS bundle 后半段（实测 38KB bundle 的 `purpose/receipt` 全被截掉，侦察提取失明）。新增 `respBodyLimit`/`truncRespBody`：前端资源（.js/.mjs/.html/根页面）留痕上限 512KB，其余响应维持 16KB 控制存储。按路径后缀判定，零靶机特化。

**理由**：组合业务缺陷的探测瓶颈不是"模型不会打"，而是平台没给它"爬业务状态机的耐心 + 真实的覆盖反馈 + 够长的单链预算 + 完整的入口/变体视野"。把这三类信号做成从真实流量确定性提取的通用基础设施，任何新靶机无需改代码即受益；门槛语义类别是多语言关键词族而非具体文案，参数变体提取不预设名字，入口字典跨应用通用——满足"可复用、不为单一测试修复"的硬约束。

**代价与边界**：门槛关键词族对全新语义类别（如未覆盖的业务前置）会漏提，需增补类别（但这是通用语义层增补，非靶机特化）；gate→维度映射是粗粒度启发式，可能把不相关维度标 blocked（偏保守，宁可多补前置不提前收敛）；参数变体提取可能带入少量非业务开关（消费侧按需过滤）；entry 字典探测增加少量侦察请求（受 max-requests 上限与 scope ACL 约束）。negative 反证闸门的 claim 级语义收紧仍为技术债（本轮未动）。

---

## ADR-013b · 业务面配额 + 变体→端点共现映射

**状态**：已采纳（2026-11-19 三靶机回归驱动的残留盲区修复）

**背景**：ADR-013 首轮三靶机回归（demo-notes/demo-wealth/notes）后仍存两类失明：① demo-wealth 的持仓/赎回/银行卡面**整体零流量**——planner 被新解锁的门槛（风险评估解锁申购）吸走全部预算，前端明明引用了这些 `/api/` 路由族却从未派单；② 参数变体只报"名字+值"，worker 拿到 `receipt=1` 后把它喷到不相关端点上全 404，真正共现的转账回执端点没测到（PRD T-01 IDOR 漏检）。

**决策**（延续 ADR-013 原则：数据驱动、零靶机特化、零额外 LLM 成本）：
- **业务面配额**：从前端 JS 提取 `/api/<segment>` 一级路由段入库为 `kind=surface` 资产；与 egress 真实流量比对得「零流量面」，三处消费——planner situation 注入 UNEXPLORED BUSINESS SURFACES 段、`coverageSplit` 把零流量面追加为**硬缺口**（关键词 covered 也不许收敛，扩展轮继续派单）、worker `knownContext` 回喂 BUSINESS SURFACES。判定依据是流量 ground truth 而非意图文本关键词。
- **变体→端点共现**：`extractFrontendVariants` 记录匹配位置，取前 400/后 200 字节窗口内的 API 调用路径（不对称窗口兼容 `api('/x',{body:{scene:…}})` 与 `const q='?scene=…';fetch('/x'+q)` 两种写法）存入 `paramVariant.Endpoints`；模板串 `` `/api/orders/${id}/confirm` `` 完整保留动作段（`${…}`→`{id}`）。planner/worker 渲染 "co-occurs with …"，worker 规则明确：先把变体打到共现端点，404 再回读 JS，不许乱喷。
- **资产合并**：`upsertAssetMerge` 同 dedup 键 JSON 浅合并、数组并集去重（上限 8），同名变体跨多个前端文件的值与共现端点累积不覆盖。

**验证**：回归实测 demo-wealth surface 12 个面全部入库，planner reasoning 明确引用面配额优先探索 `/api/recharges`+`/api/cards`；上轮零流量的持仓/申购/赎回面全部恢复真实流量（详见回归报告）；收紧后的 receipt 变体映射直接命中「any user can read any other user's transfer receipt」IDOR（verified=true，PRD T-01）。

**代价与边界**：面提取只覆盖 `/api/` 前缀约定（非此前缀的 REST 风格需增补通用模式）；拼接式路径 `'/api/x/'+id+'/pay'` 只能捕获前缀段（模板串已完整支持）；共现窗口是启发式，跨函数远距离引用会漏（偏保守，漏报共现不误报）。

---

## ADR-013c · gate 生命周期（解除机制）+ 认证/业务门分离 + token 可观测

**状态**：已采纳（2026-11-19）

**背景**：回归暴露 gate 信号是**只进不出**的：demo-notes 173 条 gate 中 169 条是 401「请先登录」，worker 登录后这些 gate 仍永久 blocked——维度永不闭合，扩展轮烧到预算耗尽；401 洪峰还淹没 planner 态势里真正需要爬的业务门。另：任务 dashboard 无法回答"这个任务烧了多少 token"，成本不可观测。

**决策**：
- **gate 解除**：同端点后续出现 2xx ⇒ `resolveGates` 写 `meta.resolved=true`；`gateStillBlocking`（纯函数，可单测）判定 `!resolved && status!=401`。`blockedDimensions` 与 situation 渲染统一走此判定——门槛是**生命周期状态**而非永久标签。
- **认证门/业务门分离**：401 归入 AUTH GATES 段聚合显示（最多 8 条 + "and N more"），不再逐条占用态势版面；业务门按类别渲染（每类最多 10 条）。`buildSituation` 与 `internalClaim` 把侦察信号类（gate/param-variant/entry/surface）从通用资产段排除，各自限额（12/12/6/10），凭据/端点等接力关键资产不再被 gate 洪峰挤出上下文。
- **空值字面量归一**（回归中新发现）：worker 脚本把 Python `None`/JS `undefined` 插值进 URL（`/api/admin/withdrawals/None/review`，实测占该面 66% 流量）产生伪 gate 分裂聚合、诱导 planner 无效重试。`normalizePath` 把整段全等于 `none/null/undefined/nil/nan/<nil>`（大小写不敏感）的段归一为 `{id}`；worker 系统提示新增 ★ REAL IDS ONLY 通用规则：没有真实 id 先走正常流程创建/列表获取，拿不到就报 inconclusive，不许拿空值路径当"已测试"。
- **token 可观测**：`getTask` 聚合 `llm_usage` 按 role 分项（planner/worker）+ total 返回 `llm_usage` 字段；dashboard 概览新增 Token KPI 卡 + planner/worker 分项条形图（输入/输出/调用数），running 任务随轮询实时刷新。数据源是既有留痕表，零新增采集。

**验证**：demo-wealth 28 条 gate 26 条 resolved（余 2 条均 401 不阻塞业务维度）；demo-notes 35 条 26 resolved；notes 162 条中 158 条 401 被聚合降噪、6 条 resolved。三靶机未解除业务门归零，维度闭合与扩展轮收敛恢复正常。回归中还暴露并修复：payment-state 关键词族过窄（6 条 critical 实锤但关键词全不命中→扩展轮空转 48 轮；补通用语义变体 + 覆盖语料纳入 evidence 前 400 字节后 6 轮收敛）、stop 竞态误标 failed（ctx 取消不再覆盖 stopped 状态）。详见回归报告。

**代价与边界**：解除判定以「同归一化端点出现 2xx」为准——同端点不同对象/不同变体可能门况不同，2xx 即整体解除偏乐观（宁可少阻塞不空转，业务门爬升提示仍保留）；401 聚合上限外的条目只计数不展示（完整清单在资产页可查）；空值归一是整段全等匹配，`nullable-fields` 这类合法路由名不受影响。

---

## ADR-014 · 交付级测试报告：三分区 + 对症修复库 + 溯源/脱敏/汇总

**状态**：已采纳（2026-11-20 实施，2026-11-22 脱敏收尾）

**背景**：对 demo-wealth 任务（106 findings）实测旧报告模块，暴露三类交付缺陷：① 59 条阴性 info 与 6 条 critical 实锤混排，风险定级被阴性稀释，读者无法定位真漏洞；② 修复建议是关键词子串匹配——`rce`⊂`enforce`/`source`、`negative`⊂`negative result` 等误配，兜底率 30%，critical 账户接管拿到泛化 session 建议；③ 报告缺授权依据（api.go 已采集 `authz_note` 但从未读取）、成本归因、覆盖度呈现，"已佐证"标签落不到具体请求，对外交付无法脱敏凭据。

**决策**：
- **发现三分区**：`confirmed`（执行器验证或流量佐证，计入风险定级/KPI）/ `negative`（已测未破，覆盖佐证不计风险）/ `review`（contradicted 优先 + unverified）。判定顺序 contradicted → isNegativeFinding → 未验证 → confirmed；`riskOf` 改按 `ConfirmedSev`。报告重排为 10 章（授权与范围/执行摘要/发现汇总/详情三节/覆盖度/资产/资源消耗/方法论/审计/免责）。
- **对症修复库**：`kwRe()` 把 ASCII 关键词编译为词边界正则（含中文退化为 QuoteMeta 子串），25 类规则按特异性降序（业务逻辑类在前、泛词在后），新增 payment-state/hardcoded-cred/otp-leak/admin-config/business-limit/auto-approve 等 6 类业务规则；阴性走 RemNone、待复核走 RemRetest。规则表是数据不是 if-else，新漏洞类只需加一行。
- **覆盖度复用**：报告直接调 planner 的 `coverageSplit`（同一判定核心不另造口径），gaps 拆为 ZeroTrafficSurfaces / Blocked / Unexplored 三态如实呈现"测了什么/没测什么"。
- **成本归因**：`llm_usage` 按 role 聚合（与 getTask/dashboard 同源），零新增采集。
- **证据溯源三通道**：① `traffic.intent_id` 精确归属（schema 增列 + runner step 事件维护 `activeIntents` 时间窗，并行多意图取最近开始者）→ ② 证据声称端点匹配 → ③ kebab 词干（`send-code`）匹配路径段（旧数据证据写动作名而非全路径）。每 finding ≤5 条，仅 method/path/status/at 不含 body。
- **脱敏 `?redact=1`**：credential 资产打码 + 秘密段全文替换 + 正则兜底（password/密码/pwd/reset to/restored to，含 "password reset to <值>" 隔词形态整短语兜底）。**mask 必须在全部切片装载后执行**（`redactReportData` 纯函数与 DB 解耦，回归测试锁定顺序语义）；三分区值拷贝同步重建。
- **跨任务汇总**：`GET /api/reports/overview?format=md|html|json&lang=&status=`，`buildReportLite` 轻量聚合（跳过资产/审批/佐证），每任务行 + 合计 + 覆盖维度并集。
- **双语纯净**：RuleMap（17 条内置/厂商规则名）+ StatusMap/DeciderMap 补全，平台文案层英文报告 CJK 零残留（靶机响应证据中的中文属原始证据合理保留）。

**验证**：demo-wealth 106 条 → confirmed 55 / negative 46 / review 5；修复兜底率 30%→9%，三类子串误配全消除；tokens 12,973,569 与 dashboard 一致；覆盖 15/15 维度；佐证留痕 44/106（词干通道把旧数据从 0 提升）；脱敏导出 demo1234/hacked123 零残留、非脱敏 39/1 处原值不受影响；overview 44 个 done 任务聚合 confirmed 517 / C-H 288 / tokens 69.5M；五路导出 + overview 全部 HTTP 200；server 包 19 个报告测试全绿（含脱敏顺序回归、词边界、rune 安全、英文无 CJK、HTML 单页容器）。

**代价与边界**：intent 归属对旧数据是启发式（时间窗 + 端点匹配），并行意图下可能误归属——新留痕带 intent_id 后精确；脱敏是"已知秘密段 + 模式"双通道，未知形态凭据（如随机 token 无上下文词）不保证覆盖，对外交付仍建议人工抽检；overview 的 buildReportLite 每任务仍扫 findings/traffic 计数，任务数上千时需物化视图（当前 44 任务 0.24s）。

**增补（2026-11-22）· 三分区判定收紧**：复验发现 confirmed 分区混入 5 条 info 阴性/未定论——worker 惯用 `(negative)` 尾注、`not present`、`absent`、`probes negative` 不在阴性正则里；`inconclusive`/`blocked by gate`/`workflow unreachable` 此前无判定分支。修复：① negativeExtraRe 补上述措辞；② 新增 `isInconclusiveFinding`（只认显式措辞不做语义推断，标题+详情前 300 字符，避免证据里引用历史结论误伤），归待复核；③ 判定顺序 negative 优先——明确"已测未破"压过详情里对历史 inconclusive 的引用；④ `partitionFindings` 抽为唯一判定入口，buildReport 与 buildReportLite 共用（此前 overview 复制 switch 会口径漂移）；⑤ remediation 对 inconclusive 走 RemRetest。实测 demo-wealth 55/46/5 → **48/49/9**（confirmed_sev 5c/26h/10m/3l/4i，c/h 实锤零损失）；overview 41 done：486/174/69。

---

## ADR-015 · 按任务独立 scope：数据面身份即授权边界

**状态**：已采纳（2026-11-23 实施，单团队生产化 P0-1）

**背景**：egress 旧实现把全部运行中任务的 scope 取并集做放行判断——任务 A 的凭据可访问任务 B 的目标（并发互扩），留痕归属靠 host 启发式反查。planner 派单预检用 `strings.Contains(sc, t)` 反向包含，`evil-mr-range.com` 能混过 `mr-range` scope。

**决策**：
- **数据面凭据 = `taskID:internalToken`**。egress 放行只查该任务自己的 scope entries。三协议身份通道：HTTP/CONNECT 用 `Proxy-Authorization: Basic`（curl/wget/requests 从带凭据 `*_PROXY` URL 自动生成）；SOCKS5 用 RFC1929 user/pass（no-auth 一律拒）；SOCKS4a 用 USERID 携带凭据。转发前剥 `Proxy-Authorization` 防凭据外泄到目标。
- **双向 scope 匹配**：域名 scope × IP 形态请求（proxychains/nmap 本地解析后出网）——正向 MatchHost + 反向 scope 域名解析缓存（60s TTL）。
- **planner 预检统一**：`targetInScope` 收敛到 `core/scope.MatchHost`，与 egress 同一判定核心。
- runner 注入六份大小写 `*_PROXY` 全带凭据 + `MRRIGHT_PROXY_USER/PASS`（proxychains 认证配置）。

**验证**：双任务并发矩阵（A→A 200 / A→B 403 / 伪造 407 / SOCKS5 同语义 / SOCKS4a 0x5A/0x5B / proxychains 域名+IP 双形态）；留痕精确归属；8 个新单测。commit b48c797。

**代价与边界**：internalToken 仍是全局共享秘密（单团队信任模型）；凭据出现在沙箱 env 与 proxy URL 中——沙箱本就属该任务，边界成立；多租户时需换 per-task 随机 token。

## ADR-015b · 重启一致性：孤儿恢复 + 轮次水位续跑

**状态**：已采纳（2026-11-23 实施，P0-2）

**背景**：server 重启后 running 任务变孤儿（planner goroutine 消失但 DB 仍 running）、pending 审批永久挂起、claimed 意图无人认领；续跑从 round 1 重烧预算。

**决策**：`recoverOnStartup()`（New 时执行）——孤儿 running→stopped（result 标注可续跑，fail-safe 不静默烧预算）；pending 审批→expired（decided_by='restart-recovery'）；pending/claimed/running 意图→failed；后台清 mrr-* 孤儿沙箱。续跑走 `resumeRound` = intents 表 max(round)+1 水位，control start 从水位续跑，预算语义=任务累计轮次。

**验证**：构造现场→kill→重启，三项落库正确；续跑日志 "planner resumed at round 2 (watermark from intents)"。commit 49cc7fd。容器形态复验同样通过（ecc407a 后）。

## ADR-015c · 全栈容器化：compose 守护 + 健康检查

**状态**：已采纳（2026-11-23 实施，P0-3）

**背景**：控制面此前宿主 nohup 运行——无进程守护、macOS 新编译二进制遭 SIGKILL 需 codesign、重启恢复逻辑缺常驻载体；用户暂无 Linux 机器，OrbStack 全容器化是过渡期生产形态且可原样平移。

**决策**：
- **server 入 compose**：多阶段镜像（golang→debian-slim + docker CLI 静态二进制），非 root(uid 1000) + `group_add` 宿主 socket GID；web/ 内嵌、data 卷持久化 jwt.key/.internal_token；`restart: unless-stopped` + `/api/version` healthcheck。pg/range/egress 同步补 restart policy。
- **网络**：新增 control-net（internal：server+egress+pg）；egress 中继上游改指 `server:8790`；server 双挂 egress-net 供 LLM API 出网（控制面与宿主运行时权限等价，隔离边界只约束 runner 沙箱）；pg 仅 internal 无公网。
- **环境代理中和**：`~/.docker/config.json` proxies 注入的 127.0.0.1:7890 在容器内不可达——core/llm Provider 改直连（`Proxy: nil`，与 runner/egress 同一原则）；compose 注 NO_PROXY 覆盖本机探测。
- `.dockerignore` 排除密钥/产物/日志进镜像层；dev.sh up 全容器化。

**验证**：崩溃自动拉起（RestartCount 递增；`docker kill` 属管理员停止不触发 restart 是 Docker 语义）；重启恢复三项落库；容器内 docker.sock 调度沙箱；E2E 任务 done（2 findings、27 traffic 全经 egress 留痕）；全栈 healthy。commit ecc407a。

**代价与边界**：docker.sock 挂载 = 宿主 root 等价权限（控制面既定信任边界，ADR-001）；OrbStack 地址池有限（本次清理 7 个空网络才建出 control-net）；`docker compose up -d` 不重建已存在容器——镜像热更新必须 `--force-recreate`。

## ADR-015d · DB 定时备份 + 恢复演练

**状态**：已采纳（2026-11-23 实施，P0-4）

**决策**：backup 服务（postgres:16-alpine，与主库同版本工具链）每日 `pg_dump -Fc`（可并行/选择性恢复）→ `.tmp` 原子落盘 → `pg_restore --list` TOC 自检 → 保留 14 份裁剪；间隔/份数 env 可覆盖。`restore.sh` 恢复到独立目标库（`--clean --if-exists` 幂等，自动建库 + 五表计数核对），生产恢复务必先用演练库验证。

**验证**：恢复库 tasks/findings/traffic/intents/approvals 计数与源库完全一致（48/735/218142/523/1354）；KEEP=1 裁剪通过。commit 5b16ea1。

**代价与边界**：备份落宿主 `backups/` 目录（与 DB 同机——磁盘级灾难不保；异地备份属 P2）；pg_dump 是在线一致性快照，不冻结写入。

## ADR-016 · 应用模型驱动规划：两阶段范式（建模 → 编译 → 渗透）

**状态**：已采纳（2026-11-23 实施）

**背景**：acme-portal-crm 真实目标归因（任务 run-M，34 findings 但 26 模块只深测 8 个，BL-1~5 业务逻辑漏洞全漏）暴露抽象维度驱动规划的结构性缺陷：①单账号低权限硬天花板 ②侦察三件套空转（无凭据枚举/根前缀未扫）③导航 href 未收割（/graphql 明文链接零触达）④覆盖度抽象关键词自欺（15/15 全绿而整模块未触达）⑤预算被单点深挖吃掉。补丁式 prompt 规则预计只能补到 ~65%，且硬规则会伤小靶机/业务链靶机（过度约束风险）。

**决策**：规划范式从"抽象维度驱动"换成"应用模型驱动"，三阶段：

- **Phase A 业务建模**（`server/appmodel.go`）：渗透前以测试工程师视角只读探查，modeler LLM 产出结构化应用模型（实体/角色矩阵/业务流状态机/模块入口/能力缺口），落库 `app_models`。runner `mode=model` 配建模方法论（收割全部导航 href 含下拉菜单、带凭据根前缀枚举、实体/流程/角色映射）；worker 回写 `model-*` 资产确定性聚合进模型。**建模闸门是质量闸不是工作量闸**：轮次上限随预算自适应（max_rounds/3，保底 2 封顶 6），小靶机 1 轮过闸零额外开销；确定性判据（≥1 模块带端点 + ≥1 角色）复核 LLM 自报。续跑已有完整模型直接跳过（不重烧预算）。
- **Phase B 计划编译**（`server/testplan.go`）：模型 → 测试矩阵（模块 × authz/tamper/logic 格）落库 `test_plans`；**预算由矩阵规模派生**（可测格数/workers × 2，软上限只抬高不压低用户显式预算，封顶 40，extend 机制仍可用）。角色全 missing 的模块标 **gap 格**——LLM 变不出凭据，编译期就标注不可测，不浪费轮次撞 403，也不许报 negative。
- **Phase C 渗透执行 + 增量重规划**：planner situation 注入 APPLICATION MODEL（权威事实）+ COMPILED TEST PLAN（未测格=派单队列，跨模块摊开禁止单点深挖）；每轮重编译矩阵（保留已测格）+ 真实触达刷新格状态；流量发现模型外新路由 → 确定性热更新模型（含非 /api 前缀的 href/action/fetch 收割，根因③兜底）→ 下轮补新格。

**scope 双层语义**：授权边界（tasks.scope）不可扩，编译产物永远 ⊆ 它，建模意图同样过 targetInScope 硬校验；测试计划可编译、可见、可审（`GET /api/tasks/{id}/model|plan`，控制台"应用模型"tab）。外部目标仍走 ADR-012 授权断言。

**覆盖双口径**：模块口径对模型计算（真实流量路径 + 意图/发现语料，HTTPS CONNECT 无路径时语料兜底），与既有维度关键词口径并列呈现（报告 md/html + 扩展轮准入）——维度全绿但整模块未触达时不允许收敛。建模意图（mode=model）不计入渗透维度覆盖语料。

**建模期低风险写白名单**：纯只读建不出角色矩阵与状态机——model 意图中的注册/登录/创建类写操作免人工审批（全程 activity 审计），delete/pay/transfer/refund 一律不豁免，deny 底线规则不受影响；渗透阶段写操作仍走正常审批。

**回退与回归**：`budget.modeling=off` 显式回退旧范式（A/B 对照/滚动升级）。三组回归：mr-range --gate 不劣化、demo-wealth 业务链不劣化、acme-portal A/B 对照。

**验证**：单测覆盖闸门判据/自适应上限/矩阵编译/gap 判定/预算派生上下限/白名单语义/href 收割正则；mr-range 门禁与 acme-portal A/B 见 evals/results。commits 874f890（Phase A）→ 51de877（Phase B）→ 1a0056a（Phase C）→ af2f9d3（派生预算 2× 封顶，过度约束防护）。

**回归暴露的平台级修复（d0115e7，可复用非靶机特化）**：三组回归（mr-range 6/6 PASS；demo-wealth 36/36 格全测/12 模块全触达/0 gap，检出 redeem 双花 critical；acme-portal A/B）暴露四个平台缺陷并修复：① 资产回喂窗口取最旧 40 条，会话/凭据/模型类接力资产被挤出（acme-portal r14 的 session_token 排第 65 位永远喂不进后续轮 → 每轮重登撞限流、误报"session 签发损坏"）→ credential/state/model-* 按类别限额取最新 + 通用池取最新 30 + 去重；② execBash 超时只杀 bash 父进程，sleep/python 子进程泄漏成孤儿 → Setpgid + kill(-pgid) 全组查杀 + 通用 EXECUTION DISCIPLINE（禁 sleep>100s、429 停重试、复用已知会话、Secure-cookie-over-HTTP 手动带 Cookie）；③ CONNECT 隧道内明文 HTTP 零留痕（python set_tunnel 形态，真实业务请求不可佐证）→ egress 隧道嗅探逐请求解析 method/path/status/body 上报（TLS 仍元数据）；④ deep 方法论补状态机复活链（failed+retryToken→revive→credit）与跨账号 reset 接管链（demo-wealth 基线检出、新范式触达未成链）。

**第⑤项根因修复（c8bc900）+ 登录判定强化（5c6001d）**：四项修复后 acme-portal worker 仍"登录失败"，深挖发现真正根因在 egress 正向代理——Go `http.Client` 零值 `CheckRedirect=nil` 自动跟随 3xx：登录成功的 `302 + Set-Cookie: session_token=…; Secure` 被代理跟到 Location，worker 只拿到最终 `200 landing`，Set-Cookie 在跟随中丢失。铁证：靶机 sessions 表已有 8 条成功会话而 worker 全程 no-session；全库 23 万条流量零 3xx。最小复现：同一登录请求，默认 client 得 200/无 cookie，禁跟随 client 得 302/完整 Set-Cookie。修复 `CheckRedirect=ErrUseLastResponse`（代理只转发第一跳，重定向语义交还 curl/python），可复用零靶机特化（OAuth/SSO/表单登录全受益）。5c6001d 同步把 EXECUTION DISCIPLINE 的登录判定改为"以原始 Set-Cookie 头为准、给出可复制捕获脚本、成功会话必须记 state 资产"。**最终 A/B（run-G，acme-portal 重置+goal 带凭据，与基线 run-N 同条件）**：r2 即登录成功（302 首次入库），会话资产跨 16 分钟 337 次命令复用；42/42 格全 tested、14 模块全触达、derived=20；55 findings（19 high：订单审批两步流绕过、跨用户 IDOR、XFF 伪造绕过登录/GraphQL 限流、跨 owner 附件写/删、ticket 状态+优先级篡改）；traffic 3108 条含 63 条 302（基线全程 0）；零 sleep>100s、零超时孤儿。修复③另以 python set_tunnel 经生产 egress 定向验证：隧道内 GET 200/401 含 query 逐条留痕。

**第⑥⑦项修复（4c2abf3）：证据结果层校验 + 角色可达确定性推导**。demo-wealth 回归暴露三项新缺陷，均已修复且零靶机特化：

- **第⑥项：阳性高危断言无结果层校验**。`evidenceHit` 只核验"路径出现过 / 值 token 命中响应体"，**不校验声称的结果与真实状态码是否一致**——worker 把 `400` 写成 `was accepted, payout=999999999` 也能 `corroborated=true`。基线 run-B 的 critical「redeem 接受超额 amount 致负 frozen」实为**误报**：traffic 铁证 `{"amount":999999999}` 两次都 `400 赎回金额不正确`（靶机 `server.js:470` 明确 `amount > h.principal` 拦截）。新增 `auditPositiveClaims` 双通道反证：①端点级——声称被接受的写端点「有 4xx 且零 2xx」；②**值级（精准关键）**——端点整体有合法成功也能反证，只看"被声称接受的那个滥用值"是否全被拒（redeem 合法小额 16×200，但 999999999 两次全 400，端点级会漏、值级抓住）。**7 类防误伤豁免全部由 11 个历史任务真实数据回放逼出**（读类绕过 / 通配前缀 `/api/fund/*` / 就地 `-> 200` 声明 / 就地 `-> 4xx` 声明 / 仅 GET 端点 / 5xx「报错但静默落盘」是真漏洞 / GET 读回证明）；另修占位 ID 过滤（`/withdrawals/None/review` 的 4xx 是 worker 拼错 URL，不是服务端拦截）、`<id>` 模板归一、反证专用匹配不做双向前缀放宽。回放终态：**精准命中唯一真误报、零误伤**。
- **第⑦项：角色可达性依赖 LLM 自觉上报 + gap 格被当作覆盖已闭合**。run-D 只跑 5 轮 13 findings 就 `coverage frontier closed`（同条件 run-Q 是 17 轮 40）。根因三段：worker 已注册 2 账号并拿到 admin 凭据（credential 资产在库），但 `model-role` 上报 **0 次** → `mergeModelAssets` 只在收到 `model-role` 时改 `Access`，模型里 `user` 永远 `missing`（模型 updated_at 早于注册成功时刻，此后未再更新）→ 3 模块 9 格全标 `gap`，而 `planGaps` **只认 pending 不认 gap**，未测反被当作"无缺口"。修复：`promoteRolesByCredentials` 从 **credential 资产 or 注册/登录 2xx 留痕**确定性推导可达性（通用端点正则，不绑靶机）；`planGaps` 把 **gap 也计入硬缺口**（凭据后续到手会重编译为 pending 继续派单），保留"全 tested 则闭合"防不收敛。
- **方法论补强**：step 6 由"被动等待 failed 对象"改为**主动驱动双分支**（完成类端点接受客户端结果标志时，先送失败值制造 failed 态，再提取 retry token 回放）——旧措辞下 worker 永远不会主动送失败值，故此前两次回归 `retryToken` 触达均为 **0**。step 5 新增**并发量级纪律**：每个并发请求须索取全部剩余余额/额度/库存（有 `full`/`all` 标志就用），只有资源仅够一次时并行成功才证明真超支；并明确"create 端点无幂等键返回 N 对象是预期行为，不是漏洞"，禁止同端点同时报"有漏洞"与"race-safe"。

**最终验证（run-A，demo-wealth 重置、同条件、带全部修复）**：7 轮 24 findings（3 critical / 1 high / 5 medium / 3 low / 12 info）、traffic 1853、**21/21 格全 tested、7 模块、零 gap**。角色热更新生效（customer/admin 全 reachable，无需 model-role 上报）。**step 6 revival 链稳定复现**：`retryToken` 触达 6 次，两条独立完整链（`{"success":false}` → `retry_81851cc7…` / `retry_fa023ab2…` → 带 token 复活 success）。**step 7 接管链 ✅** critical「Account takeover via OTP leak + forgot-password」（forgot POST 12 次）。**step 5 量级纪律决定性验证**：critical「Transfer race allows balance overdraft」——10 并发 ×50000 打 200000 余额 → 全部 201、余额 **-300000**，真击穿不变量（对比 run-Q 用 3×amount=1 得出的**误报**「非幂等」）。新闸门实战零阳性误标。

**方法论教训（写入回归规程）**：①判断"劣化"前必须回查基线证据真伪，否则会把"修好了"当成"退步了"；②新增校验闸门必须用**历史全量数据回放**调参（本轮 11 任务 ×8 轮迭代，初版 11 处标记里 10 处是误伤，直接上线会把真漏洞标成待复核）；③客观事实（有无凭据、有无测过）交确定性判据，不交 LLM 记性；④"不可测"不等于"已覆盖"；⑤竞态测试必须先量级压满。

**代价与边界**：建模轮计入总预算（派生公式补偿）；模型质量依赖 LLM 建模能力，闸门只保结构完整不保语义穷尽；模块触达判定是粗粒度（前缀/名称命中），格内深度仍靠维度口径与证据校验；账号矩阵的 missing 角色需用户补凭据才能解锁（平台不猜不撞）——但**"是否真的缺凭据"改由 credential 资产与注册/登录留痕确定性判定**，不再因 worker 漏上报而把可测模块误锁成 gap。反证闸门只标 `contradicted` 供复核，不自动改 `verified`/`severity`/`status`、不删条目。

---

## Phase 0/1/2 已知偏差与技术债（后续偿还）

> 说明：Phase 1 聚焦**检出率工程**，Phase 2 聚焦**预算深度+双层证据校验+评测体系**（ADR-009/010）。下表中多租户 / NATS / 完整双图 / RLS 强制等属**平台化基建**，尚未开工——它们不影响单租户下的检出正确性，是规模化前的债务。

| 项 | 现状 | 目标 | 偿还阶段 |
|---|---|---|---|
| 沙箱网络隔离 | ★拓扑级强制已落地：runner-net/range-net internal + egress 唯一出口 + fail-closed scope 白名单（ADR-012） | iptables 透明劫持（免依赖工具代理配置） | Phase 4 |
| scope 隔离粒度 | ★按任务独立下发已落地：数据面凭据=taskID:token，三协议身份通道 + 双向匹配（ADR-015） | per-task 随机 token（多租户） | 平台化 |
| 证据校验 | ★双层已落地：runner 自检（ADR-008）+ 控制面流量佐证（ADR-009） | server 端沙箱快照重放 evidence 命令（终极形态） | Phase 4 |
| 审批 | 长轮询 180s + 任务级审批记忆 + ★粒度可配置 settings（ADR-008/Phase 2-C）+ ★重启一致性恢复与轮次水位续跑（ADR-015b） | 通知联动 | Phase 4 |
| 端点枚举 | ★已落地：enum-endpoints 字典交叉 + POST 补扫 + 带凭据枚举（ADR-011），V3/V5 收复 | 字典演进 + 限速/退避 + MCP 扫描器生态 | Phase 4+ |
| 评测体系 | ★Evals 框架 + --gate 门禁 + CI 静态检查（Phase 3） | 多次运行取分布 + CI 集成 Evals(专用 runner) | Phase 4 |
| RLS 强制 | 策略已建，owner 连接绕过 | 非 owner 角色 + FORCE | 平台化 |
| 多租户 | 单租户 t-default | 完整 RBAC + 租户隔离测试 | 平台化 |
| 探索图 | 简化为 assets/intents/findings（+回喂复用+mode 标注） | 完整双图 nodes/edges/anchors | 平台化 |
| LLM 装饰器 | 仅 retry | pool/rec/meter 全链 | 平台化 |
| 消息总线 | HTTP 内部 API 同步 | NATS JetStream 异步 | 平台化 |
| MITM TLS | ★明文 HTTP-over-CONNECT 已逐请求嗅探留痕（d0115e7）；TLS 仍仅元数据 | 完整 TLS 解密留痕 + CA | Phase 4 |
