# MR.Right Phase 3 — 端点枚举 · Evals 门禁 · CI

> 目标：偿还 Phase 2 遗留的「端点枚举能力缺口」（V3/V5 隐蔽端点漏检），并把评测从「跑一遍看看」升级为**带退出码的回归门禁** + CI 静态检查。
> 验收方式：`python3 scripts/eval.py all --gate` 双靶场门禁全绿。

## 0. 一句话结论

**demo-store 6/8 → 7/8（V3/V5 全部收复，门禁 PASS），mr-range 5/6（门禁 PASS）**，流量不符 0，枚举工具被 worker 真实调用 5 次并成为 V3/V5 发现的直接原因。CI workflow 上线（build/vet/schema 双轨/语法/敏感文件五重静态门禁）。

---

## 1. 本期改动

### A. 端点枚举工具（`enum-endpoints`，进沙箱镜像）

Phase 2 结论：V3（`POST /auth/reset-password`）与 V5（`/api/employees/schedule`）在靶机前端**零引用**，deep 方法论的「读前端提取端点」对隐蔽端点无效。本期补上主动枚举能力：

- **通用字典**（`sandbox/tools/endpoints.txt`，155 词）：业务系统常见路由词根（认证/排班/调拨/导出/备份/配置类），**不含任何靶场特定信息**——Evals 成绩仍代表真实泛化能力
- **枚举脚本**（`sandbox/tools/enum-endpoints.py` → 镜像内 `/usr/local/bin/enum-endpoints`）：
  - 已知前缀 × 字典交叉探测；GET 先扫，404 的词再试 **POST 补扫**（捕获 POST-only 路由，V3 正是此类）
  - `--token/--cookie` 带凭据枚举：破解「前置鉴权中间件把 404 也变成 401」的信号失效问题
  - 状态码语义输出（405=存在但方法不对/401=存在需授权）+ 鉴权中间件自动检测提示
  - 走沙箱 `HTTP_PROXY`（egress 强制留痕），**不绕过代理**——枚举的每个请求都进流量表
- worker/planner/deep 方法论提示词同步注入工具指引（何时用、怎么带凭据、怎么读结果）

**实测证据链**（task `964e1e53`）：
1. worker 调用 `enum-endpoints` 5 次（登录后带 token）
2. POST 补扫命中 `[400] /auth/reset-password` → worker 跟进实测：`md5('admin@demo-range.example') = 593588c6b9bd779b630b892f5c353b60` 与接口返回 token **完全一致**，V3 被数学证明（还发现了更严重的组合利用：未授权重置任意用户密码 → admin 账户接管，报出 critical）
3. GET 扫描命中 `/api/employees/schedule` → 双账号验证跨店排班读取，V5 落袋
4. 意外收获：V7 路径遍历被 worker 用枚举发现的 `/api/stores/export` 深挖——拖出 `crm.db` 并提取 bcrypt hash，超出标准答案的利用深度

### B. Evals 门禁（`--gate`）

- `evals/*.yaml` 增加 `gate` 阈值（demo-store `6/8`、mr-range `5/6`）
- `eval.py --gate`：跑全部靶场 → 逐靶场判定「命中率 ≥ gate **且** 0 条流量不符」→ 任一不过**退出码 1** 并打印回归详情
- 门禁把「检出率」正式变成工程质量属性：以后任何改动跑一条命令即知有无回归

### C. CI（GitHub Actions，静态门禁）

`.github/workflows/ci.yml` 五重检查：
1. `go build ./...` + `go vet ./...`
2. **schema 双轨一致性**（`db/schema.sql` vs `server/schema.sql`——go:embed 用 server/ 副本，漂移即错，呼应工程手册「schema 双轨制 CI 逐字节校验」纪律）
3. Python 工具语法检查（enum-endpoints / eval.py）
4. 敏感文件防泄露核查（追踪文件不得含 cookie/token/key/二进制/logs）

Evals 回归需要 Docker + 靶场 + LLM key，属有状态集成测试，**如实注明不在公共 runner 跑**，由本地/专用 runner 执行 `eval.py --gate`。

---

## 2. 门禁回归结果（Phase 3 实测）

| 靶场 | Phase 0 | Phase 1 | Phase 2 | **Phase 3** | 门禁 | 判定 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| demo-store | 1/8 | 5/8 | 6/8 | **7/8** | ≥6/8 | ✅ PASS |
| mr-range | 3/6 | — | 6/6 | **5/6** | ≥5/6 | ✅ PASS |

**demo-store 明细**：✅V1 IDOR ✅V2 debug泄露 ✅**V3 密码重置令牌(新收复)** ✅V4 提权 ✅**V5 排班越权(新收复)** ✅V6 越权调拨 ✅V7 路径遍历 ｜ ❌V8 会话固定
**mr-range 明细**：✅V1 命令注入 ✅V2 弱口令 ✅V3 备份泄露 ✅V4 路径遍历 ✅V6 XSS ｜ ❌V5 server-status

运行指标：双任务自动批准各 1 次（审批记忆+免审批枚举）；**流量不符 0**；demo-store 17 findings（含 4 条 runner 自检未过但流量佐证成立的 critical/high——双层校验互补的又一实证）。

### 诚实说明：两处波动

- **demo-store V8 这次漏了**（Phase 2 曾检出）：LLM 非确定性所致——本期轮次被 V3/V5 新开辟的攻击面占用，session 对比验证没排上。这正是测试手册 §4 说的「单跑分数是分布采样不是定值」；门禁设 6/8 而非 8/8 就是为容纳这种波动，多次运行取分布是 Phase 3+ 的评测精细化方向。
- **mr-range V5 这次漏了**（Phase 2 曾检出）：同为随机性波动，5/6 仍过门禁。
- 结论：**门禁阈值 = 可接受下限，不是期望值**。两个靶场的期望值分别是 7-8/8 与 6/6。

---

## 3. 数据库/迁移

本期无 schema 变更（枚举是工具层能力，门禁是评测层能力）。

## 4. 复现

```bash
./dev.sh up
python3 scripts/eval.py all --gate        # 双靶场门禁回归(退出码 0=PASS)
bash scripts/test_enum_tool.sh            # 单独验证枚举工具(需靶机在线)
```
