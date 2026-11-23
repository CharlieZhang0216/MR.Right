<div align="center">

<img src="docs/brand/logo-mark.svg" width="96" alt="Mr.Right logo"/>

# Mr.Right

**AI 自主渗透验证平台**

LLM 多 agent 驱动：对**授权目标**先以测试工程师视角做业务建模探查，再从应用模型
编译测试计划与轮数预算，自主完成渗透执行 → 证据验证 → 知识图谱写回的闭环。
每个动作受审批门约束、全量留痕、结论带可复现证据。

[![CI](https://github.com/CharlieZhang0216/Mr.Right/actions/workflows/ci.yml/badge.svg)](https://github.com/CharlieZhang0216/Mr.Right/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · [快速开始](#快速开始) · [架构](#架构) · [评测](#evals-评测) · [安全模型](#安全模型)

</div>

---

> ⚠️ **合规声明**：Mr.Right 会真实地发起探测与利用行为，**仅限对你拥有书面授权的目标使用**。
> 授权范围（scope）是硬边界，越界流量在网络层被拦截并留痕。
> 详见[负责任使用政策](docs/RESPONSIBLE-USE.md)与 [SECURITY.md](SECURITY.md)。

## 这是什么

与模式匹配的漏洞扫描器不同，Mr.Right 的 agent 会**理解应用**：登录、枚举真实攻击面、
构造多步业务逻辑攻击链，并且只在拿到可复现证据时才报告漏洞。

核心能力：

| | |
|---|---|
| 🧠 **应用模型驱动规划** | 先只读建模（业务实体/角色矩阵/流程状态机/模块入口），再从模型编译测试矩阵（模块×维度）与派生轮数预算，planner 对未测格派发意图——不是固定清单，也不是抽象关键词覆盖（ADR-016） |
| 🔬 **证据优先** | 双层校验：执行器自检（证据须与实际命令输出交叉命中）+ 控制面流量佐证（egress 留痕不可篡改）；幻觉发现被标记而非包装 |
| 🛡️ **硬安全边界** | 控制面/执行面分离、一次性沙箱、网络拓扑强制 egress、高危命令人工审批 |
| 🕵️ **全程留痕** | 工具调用/观察输出/出网请求/审批决策全量入库，可回放可导出 |
| 📄 **交付级报告** | HTML（可打印 PDF）/ Markdown / JSON 三格式，中英双语；含执行摘要、风险评级、逐漏洞证据与修复建议、审计链 |
| 📊 **可回归评测** | ground truth YAML + 一键回归 + 门禁（低于阈值即失败），检出率是工程指标 |

## 架构

```
浏览器控制台(零构建 SPA · 中英切换 · 明暗主题)
        │ REST + SSE + JWT
        ▼ :8790
┌─ 控制面 server (Go 二进制容器 · 受信区) ───────────┐
│  planner(覆盖度驱动) · guard(审批门) · 双图 ·       │
│  LLM 代理(密钥不出控制面)                          │
└──────────┬─────────────────────┬─────────────────┘
   Docker API│一次性沙箱           │内部 API(X-Internal-Token)
┌──────────▼──────────┐  ┌───────▼──────────────────┐
│ 执行面 runner (不可信) │  │ PostgreSQL (RLS 就绪)     │
│ · 领意图→LLM 工具循环  │  │ tasks/intents/findings/  │
│ · bash 过 guard 预检  │  │ assets/traffic/approvals │
│ · 不连DB · 不持密钥   │  └──────────────────────────┘
│ · 出网唯一通道 ↓      │
└──────────┬───────────┘
           │ HTTP(S)_PROXY / SOCKS5 / 控制面中继
           │ (internal 网络无 NAT, 物理上唯一通路)
┌──────────▼─────────────────────────┐
│ egress 强制代理                      │
│ · fail-closed 任务级 scope 白名单    │
│   (域名/IP/CIDR, DNS 钉死解析)       │
│   + 不可禁用厂商黑名单(.gov/.mil/…)   │
│ · HTTP + CONNECT + SOCKS5/4a +      │
│   中继(:8792) · 全量留痕             │
└──────────┬─────────────────────────┘
           ▼ 仅授权范围
   你拥有书面授权的目标系统(internal 网络或
   公网 IP/域名, 授权断言门控) · 可选演示靶场
```

设计不变量（详见 [ADR](docs/adr/README.md)）：

1. **控制面永不执行攻击命令**——LLM 驱动的 bash 只在一次性沙箱内运行（ADR-001）
2. **出网强制靠网络拓扑而非君子协定**——沙箱在 internal 网络（无 NAT），egress 是唯一出口，`--noproxy` 直连必然失败（ADR-004/012）
3. **fail-closed scope 白名单**——egress 默认拒绝一切出网，仅放行运行中任务 scope 命中的 host，越界拦截并留痕（ADR-012）
4. **执行面零信任**——沙箱不连数据库、不持 LLM 密钥，被攻陷也无核心凭据可泄（ADR-001）
5. **发现须过两道独立校验**——执行器自检（ADR-008）+ 控制面流量佐证（ADR-009）
6. **外部目标须书面授权断言**——公网 IP/域名目标建任务强制确认，断言落库可审计（ADR-012）
7. **策略即数据**——拦截规则落库可配置，但厂商底线（.gov/.mil/破坏性命令 deny）任何配置都不可禁用

## 快速开始

### 前置依赖

- Docker（OrbStack / Docker Desktop / Engine）+ compose v2
- 任一 OpenAI 兼容的 LLM API Key
- Go 1.26+ 仅开发/跑单测需要（整套系统在容器内构建，宿主无需 Go 工具链）

### 启动

```bash
git clone https://github.com/CharlieZhang0216/Mr.Right.git
cd Mr.Right
./dev.sh up
```

构建镜像并**全栈容器化启动核心栈**——控制面、PostgreSQL、egress 代理、每日 DB
备份 sidecar 全部跑在容器里。所有服务带 `restart: unless-stopped` 守护与健康
检查；控制面重启后自动恢复孤儿任务/审批，并从轮次水位续跑扫描（ADR-015b/c/d）。

演示靶场是**可选的**（核心引擎零依赖——任何授权目标都能扫）。需要演示或跑
检出率回归门禁时才启动：

```bash
./dev.sh up --demo     # 核心栈 + mr-range 演示靶场
```

| 服务 | 地址 |
|---|---|
| 控制台 | http://localhost:8790（默认仅绑定本机回环） |
| 控制面 | 容器 `mrright-server`（健康检查 + 崩溃自动拉起） |
| PostgreSQL | 127.0.0.1:5434（开发默认凭据，可用 `MRRIGHT_PG_PASSWORD` 覆盖） |
| egress 代理 | 容器 `mr-egress`（仅 internal 网络） |
| DB 备份 | 容器 `mrright-backup` → `./backups/`（每日 pg_dump，保留 14 份） |

日志：`docker logs mrright-server`（或 `./dev.sh logs`）、`docker logs mr-egress`。

控制面持有 LLM key 与 JWT 签名密钥，默认只绑 `127.0.0.1`。需要远程访问时设置
`MRRIGHT_LISTEN_ADDR` 并自行前置 TLS 与认证——见 [SECURITY.md](SECURITY.md)。

**恢复演练**：`docker exec mrright-backup sh /restore.sh <备份文件> <目标库>`
恢复到独立数据库并打印行数核对——切勿未经演练直接覆盖生产库。

### 首次使用

1. 打开控制台 → **初始化管理员**（自设密码）
2. **设置** → 配置 LLM（Base URL / Model / API Key——密钥仅存控制面，沙箱 runner 经内部代理调用、不持密钥）
3. **任务 → 新建**：scope 填你的授权目标（用 `--demo` 启动时可填 `mr-range`），目标如「找出高危漏洞并给出可复现证据」
4. 任务详情看**实时活动流**：planner 派意图 → 沙箱执行 → 发现写回图谱
5. 高危命令进**审批**队列，放行/拒绝（同任务同规则批一次后自动放行，可在设置中关闭）
6. 任务完成后**导出报告**（HTML 可打印为 PDF / Markdown / JSON）

### 可选演示靶场

`range/vulnapp` 预埋 6 个真实可利用漏洞（`answer.yaml` 为 ground truth）：
OS 命令注入、弱口令+数据库凭据泄露、备份文件暴露、路径遍历、内部信息泄露、反射型 XSS。
仅供本地评测与回归门禁使用，不在默认部署中（`./dev.sh up --demo` 启用）。

### 测试真实目标（授权前提下）

Mr.Right 不限于演示靶场——任何你**拥有授权**的系统都可以作为目标。建任务时把
目标写进 scope（公网 IP / 域名 / `host:port` / CIDR）即可：

1. **scope 是物理强制的**。沙箱运行在无 NAT 的 internal Docker 网络里，
   egress 代理是唯一出口；egress **fail-closed**：每个请求必须命中运行中
   任务的 scope 白名单，其余一律拒绝并留痕。`--noproxy` 绕不过去——直连
   在链路层就失败。
2. **书面授权是硬门槛**。scope 含外部目标时，控制台强制勾选授权声明
   （server 端二次校验，API 直调也绕不过）；断言时间与授权编号随任务
   落库，进入审计链。
3. **端口扫描同样纳管**。nmap 经 proxychains → egress SOCKS5 走同一条
   受控通路（仅 `-sT` TCP connect 扫描；原始套接字扫描在沙箱内物理不可用
   ——这是设计取舍）。每条隧道连接都过 scope 校验并留痕。
4. **厂商底线永远生效**。`.gov` / `.mil` / `.edu` 与破坏性命令的 deny
   规则不可禁用。

scope 条目语法：域名（含子域）、IP、`IP:port`、CIDR。域名解析在代理侧
钉死（防 DNS rebinding）。

## Evals 评测

检出质量是可回归的工程指标，而非演示话术。评测框架随仓库提供：

```bash
./dev.sh up --demo                    # 回归门禁需要演示靶场
export MRRIGHT_PASS=<管理员密码>
python3 scripts/eval.py all --gate    # 全部靶场回归, 低于门禁退出码非0
python3 scripts/eval.py mr-range      # 单靶场
python3 scripts/eval.py --score-only <task-id> mr-range   # 重评分已有任务
```

`evals/<range>.yaml` 定义预埋漏洞、匹配特征与门禁阈值。你可以为任何自己掌控的目标
编写 ground truth 文件，并把 `--gate` 接入 CI 做回归。

## 控制台与报告

控制台为零构建单页应用（设计令牌/内联 SVG 图标/明暗主题/**一键中英切换**/响应式，
`scripts/test_ui.py` 浏览器自动化测试覆盖）。

任务详情 7 个 Tab：概览 · 实时活动流（SSE）· 漏洞（抽屉含证据+可信度徽章+确认/误报工作流）·
资产 · 流量 · 审批 · 意图。

报告服务端生成（`GET /api/tasks/{id}/report?format=html|md|json&lang=zh|en`），
结构对标专业渗透测试交付物：封面元信息、执行摘要（风险评级+严重度分布）、发现汇总、
逐漏洞详情（证据+修复建议）、资产清单、方法论、流量与审批审计、免责声明。

## 项目结构

```
cmd/server/     控制面入口(API+控制台+planner+沙箱调度)
cmd/runner/     执行面 agent(沙箱内运行)
cmd/egress/     强制出网代理(ACL+留痕)
core/llm/       OpenAI 兼容 Provider(重试+JSON提取)
core/guard/     拦截规则引擎(命令面/主机面)
server/         控制面: auth/routes/sse/planner/sandbox/internal-api/report
db/schema.sql   幂等 schema(重启即迁移) + RLS + seed 规则
web/            控制台 SPA(index.html + i18n.js + favicon)
sandbox/        沙箱镜像(runner+egress+工具, 非root)
range/vulnapp/  内置演示靶场 + answer.yaml
evals/          ground truth + 评测框架
deploy/compose/ 本地基础设施编排
docs/           ADR/品牌资产/合规政策
```

## 安全模型

一句话威胁模型：**LLM 是一个不可信的雇员——关在一次性房间里、没有手机、门有人把守。**

- 沙箱：一次性（`--rm`）、非 root、资源受限（CPU/RAM/PIDs）
- 网络：沙箱在 internal Docker 网络（无 NAT），egress 代理是物理上唯一出口——绕过尝试在链路层失败
- ACL：**fail-closed** 的任务级 scope 白名单（域名/IP/CIDR，DNS 钉死解析）+ 不可禁用的厂商黑名单；越界请求拒绝并留痕
- 授权门：外部目标任务必须显式确认书面授权（控制台+server 双重强制，全程留痕）
- 审批门：破坏性/写操作/爆破类命令挂起等人工决策；审批记忆按任务+规则粒度、全审计、可关闭
- 证据：发现必须携带真实命令输出；high/critical 声称经执行器与控制面双层交叉校验
- 密钥：LLM key 不出控制面；内部 API token 每次部署生成、不入库

用户侧义务与红线见 [`docs/RESPONSIBLE-USE.md`](docs/RESPONSIBLE-USE.md)。

## 文档

- [架构与核心逻辑讲解](docs/ARCHITECTURE-EXPLAINED.html)（图解版：双层 Agent 循环、覆盖驱动规划、命令闸门、fail-closed 出网、反幻觉双层校验，适合给别人讲解）
- [架构决策记录 ADR](docs/adr/README.md)（ADR-001…016）
- [负责任使用政策](docs/RESPONSIBLE-USE.md) · [使用条款](docs/EULA.md) · [SECURITY.md](SECURITY.md)
- [品牌规范](docs/brand/BRAND.html)

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。开发环境 `./dev.sh up`；
提 PR 前请跑 `go vet ./...`、`python3 scripts/check_i18n.py` 与评测门禁。

## License

Apache License 2.0，见 [LICENSE](LICENSE)。
**商标说明**：本许可不授予 "Mr.Right" 名称与 logo 的使用权（Apache-2.0 §6）。

---

<div align="center">

**自主性是能力，可控性才是产品。**

</div>
