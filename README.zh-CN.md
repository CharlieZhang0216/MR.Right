<div align="center">

<img src="docs/brand/logo-mark.svg" width="96" alt="Mr.Right logo"/>

# Mr.Right

**面向授权安全测试的实验性平台**

[English](README.md) · [文档](docs/README.md) · [贡献](CONTRIBUTING.md) · [安全](SECURITY.md)

</div>

## 定位

Mr.Right 由 LLM 辅助规划测试、向一次性 runner 派发工作、检查观测并审阅发现。仅可在约定范围和预算内，对你拥有或取得书面测试授权的系统使用。

这是实验性软件，不是生产安全保证服务。发现、报告和覆盖标签都需要人工复核；未发现问题不代表目标安全。

## 能力与边界

| 领域 | 当前能力 |
|---|---|
| 规划 | 应用建模与模块×维度测试计划；事实驱动的意图链与凭证据关闭的不适用声明 |
| 执行 | 容器化 runner、任务级出网检查、命令预检及审批记录；凭据/MFA/scope 问题的人工问答接力；可选任务级出网节流档位 |
| 证据 | runner 自检与独立 egress 来源佐证，带意图级流量归属，受可见性和归因限制 |
| 审阅 | 双语控制台（含事实/声明审计与过程检索）及 HTML、Markdown、JSON 报告 |

runner 不可信。server 及其 Docker socket 是可信高权限组件。已有控制不能保证每条命令均遵守审批、每个事件都可靠送达，也不能保证被攻陷的 runner 无法泄露任务数据。详见维护中的[架构与限制](docs/ARCHITECTURE.md)。

## 快速开始

本地工作副本需要 Docker Compose v2、Bash、Python 3 和 curl。本地开发及回归测试另需 Go 1.26.11 或更高版本、Node.js 22。启动服务本身不需要 LLM 密钥；执行 LLM 驱动测试需要配置并产生服务商费用。

在仓库根目录运行：

```bash
./dev.sh up
# 可选：同时启动合成靶场 mr-range，不创建测试任务。
./dev.sh up --demo
```

控制台默认 http://localhost:8790，仅绑定本机回环。PostgreSQL 默认不映射宿主端口。`./dev.sh down` 只停止服务、不显式移除；一次性 runner 原有的运行时清理机制仍可能生效。

管理员初始化、密钥管理、备份恢复契约及可选评测见[入门指南](docs/GETTING_STARTED.md)。启动靶场不授权测试其他目标，也不会自动执行攻击。

## 验证状态

P0 代码回归验证特定实现契约。通过回归**不等于生产安全验收或检出率验收**。LLM Evals 是另行授权、付费、显式选定合成靶场 `mr-range` 的运行；CI 不执行它们。缺少 Evals 不得声称已完成检出验收。

## 文档与贡献

[文档索引](docs/README.md) 导航维护中的操作指南、架构、发布检查及政策。运行目录保持原位。无密钥 PR 检查与隔离数据库测试见 [CONTRIBUTING.md](CONTRIBUTING.md)，私密漏洞报送指引见 [SECURITY.md](SECURITY.md)。

## 许可证

既有 [Apache License 2.0](LICENSE) 保持不变。社区合理使用指引和商标说明不增加代码许可证限制。Apache-2.0 §6 通常不授予 Mr.Right 名称或 logo 的使用权。
