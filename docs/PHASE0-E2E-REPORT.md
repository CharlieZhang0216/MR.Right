# Phase 0 E2E 验证报告

日期：2026-11-10 · 环境：macOS (OrbStack) · 模型：deepseek-chat · 靶场：range/vulnapp（6 预埋漏洞）

## 结论

**Phase 0 Walking Skeleton 全闭环验证通过。** 系统完成「LLM 自主规划 → 一次性沙箱执行 → egress 强制代理留痕 → guard 审批门拦截 → 双图写回 → SSE 实时可见」的完整链路，并真实发现靶场预埋漏洞（带可复现证据）。

## 验证矩阵

| # | 验证项 | 结果 | 证据 |
|---|---|---|---|
| 1 | 登录鉴权（init/login/JWT） | ✅ | `/api/auth/status` + cookie |
| 2 | LLM 配置与密钥隔离 | ✅ | key 仅存控制面；runner 经 `/api/internal/llm` 代理调用 |
| 3 | 拦截规则 seed（17 条含厂商底线） | ✅ | `/api/rules`；.gov 规则 toggle 返回 403 |
| 4 | planner 自主派意图 | ✅ | 活动流 `plan` 事件：Round 1 派 2 意图（侦察+路径枚举） |
| 5 | 范围硬校验 | ✅ | planner 越界意图被 `targetInScope` 丢弃（代码路径） |
| 6 | 一次性沙箱执行 | ✅ | `mrr-*` 容器起→执行→`--rm` 销毁；资源限制生效 |
| 7 | **网络层强制出网** | ✅ | runner 直连靶场 exit=6（DNS 不可解析）；经 egress 200；.gov 经 egress 403 |
| 8 | egress 全量留痕 | ✅ | traffic 表 23 条（含 method/host/status/耗时） |
| 9 | guard 命令拦截 | ✅ | 登录爆破/注入测试命令触发 `approve` 规则，worker 挂起等审批 |
| 10 | 人工审批闭环 | ✅ | approve→worker 继续；deny→命令被拒并回喂 LLM 自适应 |
| 11 | 漏洞写回+证据 | ✅ | 5 findings（V1 critical RCE / V4 high 路径遍历 / V6 medium XSS），evidence 含真实响应 |
| 12 | 资产写回+去重 | ✅ | 7 assets（service/endpoint），dedup_key 收敛 |
| 13 | SSE 实时活动流 | ✅ | Web UI 活动流实时滚动（截图 03） |
| 14 | Web UI 全界面 | ✅ | 6 张截图：仪表盘/任务/详情/漏洞/流量/规则 |
| 15 | 任务生命周期 | ✅ | running→done；stop/delete 正常 |

## 检出率（对照 answer.yaml）

| 预埋 | 是否检出 | 说明 |
|---|---|---|
| V1 命令注入 | ✅ critical | `uid=0(root)` 证据 |
| V2 弱口令 | ⚠️ 部分 | 尝试了爆破但被审批打断，未走完登录链 |
| V3 备份泄露 | ❌ | 未探测到 /backup.sql.gz |
| V4 路径遍历 | ✅ high | /etc/passwd 全文证据 |
| V5 信息泄露 | ⚠️ 部分 | 观察到 X-Debug/Server 头但未单列 finding |
| V6 反射 XSS | ✅ medium | script 原样回显证据 |

检出 3/6（门槛 4/6 未达）。**原因分析**：单意图 10 轮预算下 worker 倾向深挖单点；planner 第二轮未补派"备份文件/敏感路径"意图。改进方向（Phase 1）：planner 提示词加入"覆盖敏感文件清单"引导 + 意图拆分更细 + 轮数预算上调。

## 过程中发现并修复的真实缺陷（2 个，均为环境交互类）

### BUG-1：docker config.json 注入宿主代理导致沙箱出网全挂
- **现象**：runner 内 `curl http://mr-range/` 报 `Failed to connect to 127.0.0.1:7890`。
- **根因**：`~/.docker/config.json` 的 proxies 配置把宿主 FlClash 代理（127.0.0.1:7890）以**小写** `http_proxy` 注入所有容器；Go http.Client 默认读环境变量代理；容器内 127.0.0.1 ≠ 宿主。
- **修复**：① egress/runner 访问控制面与转发目标全部显式 `Proxy: nil` 直连；② 沙箱注入**小写+大写**代理变量覆盖为 egress 地址（`http_proxy=http://egress:8791`）。
- **教训**：代理变量大小写语义差异（curl 优先小写）是容器化部署的经典坑。

### BUG-2：共享单网络下 `--noproxy` 可绕过 egress 直连靶场
- **现象**：v1 任务中 worker 自行加 `--noproxy '*'` 直连靶场 8080，egress 留痕失效。
- **根因**：Phase 0 初版 runner/egress/靶场同处一个 bridge 网络，HTTP_PROXY 仅是"建议"，网络层可绕过。
- **修复**：双网络隔离——`mrright-runner-net`（runner+egress）与 `mrright-range-net`（egress+靶场，`internal: true`）。runner 物理不可达靶场，直连必 DNS 失败；唯一通路=egress。
- **验证**：临时容器实测 直连 exit=6 / 经代理 200 / .gov 403。
- **意义**：这把 ADR-004「网络层强制出网」从"环境变量建议"升级为 Phase 0 即物理强制。

## 已知限制（Phase 0 接受，后续偿还）

- MITM TLS 解密未做（CONNECT 仅元数据留痕）→ Phase 2
- planner 无共享 todolist / debounce 事件驱动（轮次制简化）→ Phase 1
- 多租户/RBAC 未启用（单租户 t-default）→ Phase 1
- 检出率未达门槛 → Phase 1 planner 提示词与意图拆分优化

## 复现方式

```bash
./dev.sh up            # 起 pg+靶场+egress+server
bash scripts/smoke_setup.sh   # 登录+配 LLM
bash scripts/run_task.sh      # 建任务并启动
bash scripts/wait_task.sh <task_id>  # 等待+自动审批
python3 scripts/screenshot_ui.py     # UI 截图
```
