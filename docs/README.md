# Documentation / 文档

Mr.Right is experimental software for authorized security testing. These maintained guides describe operating contracts and known limits, not a certification of production safety or detection quality. 中文概览见[仓库说明](../README.zh-CN.md)；操作和发布前请阅读下列维护文档。

| Document | Purpose |
|---|---|
| [Getting started](GETTING_STARTED.md) | Local prerequisites, startup, credentials, optional synthetic evaluation, backup and restore |
| [Architecture](ARCHITECTURE.md) | Components, trust boundaries, evidence semantics, migration and remaining work |
| [Architecture decisions](adr/README.md) | Published ADRs: intent attribution, operator handoff, noise governor, semantic closure |
| [Release checklist](RELEASE_CHECKLIST.md) | Verification records, data authorization and owner-controlled publication decisions |
| [Contributing](../CONTRIBUTING.md) | No-secret checks, isolated PostgreSQL tests and review expectations |
| [Security policy](../SECURITY.md) | Confidential vulnerability reporting and deployment precautions |
| [Changelog](../CHANGELOG.md) | Unreleased changes and explicit verification limits |
| [Responsible use](RESPONSIBLE-USE.md) | Community expectations for authorized, scoped testing |
| [Terms of use](EULA.md) | Existing usage terms; unchanged by this documentation update |
| [License](../LICENSE) | Existing Apache-2.0 code license |

The operating contracts and limitations in these maintained guides take precedence over historical design aspirations as descriptions of current behavior. Community acceptable-use guidance, usage terms, and trademark notices are not additional restrictions on the Apache-2.0 code license.

Runtime directories `cmd/`, `core/`, `server/`, `web/`, `db/`, `sandbox/`, `range/`, and `deploy/` remain in their existing locations. The documentation update does not relocate application code or remove user material. Publication and retained-data decisions belong to the repository owner; see the release checklist.
