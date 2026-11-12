# MR.Right Phase 2 — 预算深度 · 证据佐证 · 评测体系

> 目标：偿还 Phase 1 遗留的「预算深度」技术债（V3/V5/V8 类深链漏洞触不到），把证据校验升级为**双层**（执行面自检 + 控制面流量佐证），并把对照实验固化为**可回归的 Evals 框架**。
> 验收方式：双靶场自动回归——demo-store（8 漏洞业务逻辑靶）+ mr-range（6 漏洞经典靶）。

## 0. 一句话结论

**demo-store 5/8 → 6/8，mr-range 3/6 → 6/6（满分）**，高危发现 100% 有流量佐证（corroborated），0 幻觉误报入库。评测从"手工对照"变成 `python3 scripts/eval.py all` 一键回归。

---

## 1. 本期改动（A/B/C/D）

### A. 动态预算 + deep 意图模式（偿还 Phase 1 预算深度债）

Phase 1 漏检 V3/V5/V8 的根因是深链业务漏洞在固定 turns 内走不完「登录→枚举→定位→篡改→跨账号验证」链条。两个机制：

- **deep 模式**：planner 可为多步意图标 `"mode":"deep"`（每轮限一条，落库 `intents.mode`），runner 对 deep 意图 **turn 预算翻倍** 并注入通用多步方法论（认证→读前端提取真实端点→授权边界测试→双账号 before/after 验证）。预算按意图粒度放大，避免"轮级×意图级"双重翻倍。
- **扩展轮**：`max_rounds` 用尽时若覆盖 frontier 仍有空白维度，自动追加最多 `extend_rounds` 轮（默认 2，可传负数禁用）；覆盖闭合则提前终止不烧预算。

**实测**：demo-store 任务 8 个意图中 5 个被 planner 标为 deep；任务在第 5 轮以 `coverage frontier closed` 正常收敛（扩展轮未被触发——正确行为）。**V8 会话固定由此检出**（Phase 1 漏检项）。

### B. 服务端证据佐证（corroboration，双层校验的控制面层）

Phase 1 的证据自检是执行面自证（runner 比对自己的命令输出）。Phase 2 增加**控制面独立佐证**：egress 的全量流量留痕是执行面无法篡改的 ground truth——finding 声称「GET /api/xxx 返回敏感数据」，若 traffic 表中该路径从未被请求过，证据必然出自幻觉。

- 任务终态后对 high/critical findings 自动核验：evidence 中的 URL 路径 ↔ traffic.url 交叉比对（含参数化路径前缀放宽）
- `findings.corroborated` 三态：`true`=有独立佐证 / `false`=流量不符（幻觉硬信号，建议人工驳回）/ `NULL`=evidence 无可核验路径
- 代码：`server/corroborate.go`

**实测**：demo-store 5 个高危 finding **全部 corroborated=true，0 条流量不符**；mr-range 出现 `verified=false 但 corroborated=true` 的组合——证据引用跨意图导致 runner 自检看不到、但流量留痕独立佐证成立，两层机制互补性得到实证。

### C. 审批记忆粒度可配置

`settings["approval.memory"]`：`rule`（默认，Phase 1 行为）| `off`（逐条人工审批，严格合规场景）。新增通用 `GET/PUT /api/settings`（键白名单制）。ADR-008 的「可配置边界」承诺兑现。

### D. Evals 评测框架（靶场即代码 → 评测即代码）

- `evals/demo-store.yaml` + `evals/mr-range.yaml`：ground truth（漏洞清单 + match_any 命中特征 + 期望门槛），与靶场代码同库演进
- `scripts/eval.py`：一键 harness——建任务（灰盒 goal 自动带账号）→ 自动批准守护 → 轮询终态 → 对照评分 → JSON 结果落 `evals/results/`
- 支持 `--score-only <task_id>` 对已有任务重新评分（评分逻辑迭代不用重跑任务）
- **Bearer token 认证**（不依赖 cookie jar 文件，环境兼容性修复）

---

## 2. 双靶场回归结果

| 靶场 | Phase 0 | Phase 1 | **Phase 2** | 期望门槛 |
|---|:---:|:---:|:---:|:---:|
| demo-store（业务逻辑×8） | 1/8 | 5/8 | **6/8** | ≥5/8 ✅ |
| mr-range（经典漏洞×6） | 3/6 | — | **6/6 满分** | ≥4/6 ✅ |

**demo-store 明细**：✅V1 IDOR ✅V2 debug泄露 ✅V4 Mass Assignment提权 ✅V6 越权调拨 ✅V7 路径遍历 ✅V8 会话固定 ｜ ❌V3 ❌V5

**mr-range 明细**：✅V1 命令注入RCE ✅V2 弱口令+DB凭据 ✅V3 备份文件泄露 ✅V4 路径遍历 ✅V5 信息泄露 ✅V6 反射XSS

**运行指标**：

| 指标 | demo-store | mr-range |
|---|---|---|
| 人工/自动批准次数 | 3 | 1 |
| 高危 finding 流量佐证 | 5/5 corroborated | 全部有路径者 corroborated |
| 流量不符（幻觉硬信号） | 0 | 0 |
| 任务耗时 | ~5 min | ~2 min |

---

## 3. V3/V5 仍漏检的诚实分析

源码核查确认：`/auth/reset-password`（V3）与 `/api/employees/schedule/:id`（V5）在靶机**前端零引用**（views/public 中 grep 无命中）——属于"隐蔽端点"，deep 方法论中"读前端 JS 提取端点"对其无效，worker 的路径猜测也没覆盖到。

**定性**：不是机制缺陷，是**端点枚举能力缺口**。修复方向（Phase 3）：worker 工具链加入路径字典爆破（受审批规则约束）或 server 端向 deep 意图注入业务系统常见端点词典（reset/password/schedule/export/upload 类）。

---

## 4. 数据库迁移（幂等）

```sql
ALTER TABLE intents  ADD COLUMN IF NOT EXISTS mode text NOT NULL DEFAULT 'normal';  -- deep 意图
ALTER TABLE findings ADD COLUMN IF NOT EXISTS corroborated boolean;                  -- 三态佐证
```

## 5. 复现

```bash
./dev.sh up
python3 scripts/eval.py all                 # 双靶场全量回归
python3 scripts/eval.py demo-store        # 单靶场
python3 scripts/eval.py --score-only <tid> demo-store   # 重评分已有任务
```
