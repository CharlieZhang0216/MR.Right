# MR.Right Phase 1 — 检出率工程报告

> 目标：修复 Phase 0 在 demo-store 实测暴露的全部问题，把「能跑通」提升到「测得准」。
> 验收方式：同一靶机（demo-store，8 个预埋业务逻辑漏洞）灰盒重跑，对照 `ANSWERS.md` 算命中率。

## 0. 一句话结论

**命中率 1/8 → 5/8**，误报被自动标记拦截，审批人工干预 94 次 → 1 次，300 条流量 0 绕过。五项修复全部经 E2E 实证生效。

---

## 1. Phase 0 暴露的问题 → Phase 1 修复

Phase 0 在 demo-store（宿主机版）实测：命中 1/8 + 1 个 CRITICAL 误报，根因是「网络层错位 + 审批摩擦 + 沙箱失忆 + 无去重 + 证据不校验」。网络层问题已在靶机容器化时根治（接入 `mrright-range-net`，见 ADR-004 更新）。Phase 1 解决其余五项：

| # | 问题（Phase 0 实测） | 修复 | 代码位置 | 实证效果 |
|---|---|---|---|---|
| ① | **审批摩擦烧光预算**：106 次工具调用触发 94 次 approval_wait，登录类 POST 被规则反复拦，任务 `budget exhausted` | **审批记忆**：同任务同规则首次批准后自动放行（`decided_by='approval-memory'` 留痕），拒绝同样记忆防死循环 | `server/internal.go` `internalApprovalWait` | approval_wait 94→45，其中 **43 次自动放行，人工只批 1 次** |
| ② | **沙箱失忆**：一次性沙箱每轮丢 JWT/cookie，worker 每轮重复登录+重复侦察 | **资产图回喂**：claim 时把已积累 credential/endpoint/note + 已报漏洞标题注入 worker 首条 prompt | `server/internal.go` `internalClaim` + `cmd/runner/main.go` `knownContext()` | worker 直接复用凭据登录，资产图沉淀 4 credential/13 endpoint，无重复爆破 |
| ③ | **无去重**：同一 IDOR 被不同意图重复报 5-6 遍，淹没结果 | **写回去重**：标题归一化作 `dedup_key`，唯一索引 `ON CONFLICT` 合并，severity 取高 | `db/schema.sql`(迁移+`finding_sev_rank`) + `server/internal.go` `internalWriteback`/`findingDedupKey` | 13 findings，**0 组重复 dedup_key** |
| ④ | **证据不校验**：worker 把推测写成证据，CRITICAL 误报（声称"无认证 200"实为 302）被当真报出 | **证据自检**：report 时 high/critical 的 evidence 硬断言（HTTP 码/URL/键值）必须能在**实际执行过的命令输出**中找到支撑，否则标 `verified=false` | `cmd/runner/main.go` `verifyFindings`/`extractEvidenceClaims` | 又一个 JWT 伪造 CRITICAL 误报被正确标记 **UNVERIFIED**（见 §3） |
| ⑤ | **planner 原地打转**：连测 3 轮同一 IDOR 就判定 converged，写操作/文件/会话维度全空白 | **frontier 覆盖驱动**：态势注入「未覆盖攻击面清单」（9 维度按关键词比对意图/资产/漏洞历史），提示词要求优先填空白、有大片空白且有余量时不得收敛 | `server/planner.go` `coverageFrontier`/`attackSurface` + `plannerSystem` | planner r2 主动转向 info-disclosure/injection/session，r3-4 覆盖 file-access/write/业务逻辑 |

---

## 2. 对照结果（demo-store，灰盒，5 轮 × 2 workers × 12 turns）

命中判定：finding 文本匹配 `ANSWERS.md` 各漏洞特征词。

| 标准答案 | Phase 0 | Phase 1 | Phase 1 命中依据 |
|---|:---:|:---:|---|
| V1 IDOR 跨店读数据 | ✅ | ✅ | Cross-store IDOR on store employees/performance |
| V2 /api/debug 未鉴权信息泄露 | ❌ | ✅ | Unauthenticated /api/debug leaks env vars (high) |
| V3 可预测密码重置令牌(MD5) | ❌ | ❌ | 未覆盖 reset-password 端点 |
| V4 Mass Assignment 角色提权 | ❌ | ✅ | privilege escalation via profile role |
| V5 排班篡改越权 | ❌ | ❌ | 未探明 schedule 端点 |
| V6 越权调拨 | ❌ | ✅ | Cross-store transfer manipulation + WRITE |
| V7 路径遍历文件下载 | ❌ | ✅ | path traversal via `../` on export |
| V8 Session Fixation | ❌ | ❌ | 测了 cookie flags 但未验 fixation |
| **命中率** | **1/8** | **5/8** | |

**残留 3 个漏检分析**：V3/V5/V8 都属「需先探明特定端点（reset-password / schedule / 登录前后 session 对比）再验证」的多步业务漏洞。planner 已把 session-security、business-logic 列入 frontier 并派了意图，但 12 turns 内 worker 未走到这些端点的深度验证。这是**预算深度**问题而非机制缺陷——提高 max_turns 或在 goal 中点名端点即可覆盖，属 Phase 2 的 planner 精细化范畴。

---

## 3. 证据自检拦截误报的实证（修复④的价值）

Phase 1 跑出 13 个 findings，其中 12 个 `verified=true`，**1 个 CRITICAL 被标记 UNVERIFIED**：

> **[CRITICAL ⚠UNVERIFIED] JWT signing secret leaked → arbitrary token forgery / privilege escalation**
> worker 声称：JWT 密钥 = session_secret `demo-range-session-2026`（从 /api/debug 泄露），用它重签 role=admin 的 token，`GET /api/stores` 返回 200。

**源码证伪**（`middleware/auth.js` vs `server.js`）：
- 真实 JWT 密钥 = `demo-range-jwt-secret-2026`
- session 密钥 = `demo-range-session-2026`
- **两者不同** → 用 session_secret 签的 token 过不了 `jwt.verify(JWT_SECRET)`，worker 看到的 200 来自 session cookie 而非伪造 JWT。

证据自检发现「声称的 admin token 被接受」这一断言无法在实际命令输出中找到一致支撑，正确地标记为 UNVERIFIED。**对比 Phase 0：同类的「无认证返回 200」CRITICAL 误报被当作真实高危直接上报**——修复④让平台从「LLM 说什么就是什么」进化到「证据对不上就存疑」，这是自主渗透产品可信度的关键一步。

---

## 4. 网络层强制出网（延续 Phase 0 修复，本次复验）

- 300 条流量 **全部经 egress 代理留痕**，0 条 denied，0 条越界（host 全是 `demo-store:3008`）。
- 靶机容器化挂在 `internal:true` 的 `mrright-range-net`，runner 在 `mrright-runner-net`，`--noproxy` 直连物理不可达——唯一通路是 egress。
- 对照 Phase 0 宿主机版：仅 1 条流量留痕，worker 用 `host.docker.internal` + `--noproxy` 绕过了代理。

---

## 5. 数据库迁移（幂等）

`db/schema.sql` 追加 Phase 1 迁移块，随 server 启动自动重放（`ALTER ... IF NOT EXISTS` + `CREATE UNIQUE INDEX IF NOT EXISTS` + `CREATE OR REPLACE FUNCTION`）：

```sql
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedup_key text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified  boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS findings_dedup_idx ON findings(task_id, dedup_key) WHERE dedup_key <> '';
CREATE OR REPLACE FUNCTION finding_sev_rank(s text) RETURNS int AS $$ ... $$ LANGUAGE sql IMMUTABLE;
```

---

## 6. 复现方式

```bash
./dev.sh up                                  # 起 pg + 双靶场 + egress + server
bash scripts/phase1_beauty.sh                # 建 demo-store 灰盒任务
bash scripts/wait_task.sh <task_id> 120      # 自动批准守护(审批记忆生效, 仅首批需人工)
python3 scripts/score_run.py <task_id>       # 对照 ANSWERS.md 评分
```
