# Mr.Right 使用条款与可接受使用政策（Terms of Use & Acceptable Use Policy）

> 本文件为社区文档草稿，不构成法律意见；正式商用部署前请由执业律师审定。

## 1. 许可

Mr.Right（以下简称"本软件"）依据 **Apache License 2.0** 授权，全文见根目录
[LICENSE](../LICENSE)。本文件**不是**许可协议的一部分，也不修改 Apache-2.0
的任何条款；它是社区层面的**可接受使用政策（AUP）**，说明维护者期望的使用
边界。Apache-2.0 授予的权利不因本政策而减损。

**商标**：Apache-2.0 §6 不授予商标权。"Mr.Right" 名称与 logo（`docs/brand/`）
不得用于衍生项目的命名或宣传，除非另行获得书面授权。

## 2. 期望的使用

- 在**本地隔离环境**（实验室、靶场、获得书面授权且网络隔离的测试环境）中进行
  安全测试技术的研究、验证与教学；
- 阅读、学习、审计本软件源代码；
- 在获得目标系统所有者**书面授权**（RoE）的前提下，对授权范围内的目标执行
  渗透测试验证。

## 3. 禁止的使用（红线条款）

1. 对任何未获得书面授权的系统、网络、应用发起扫描、探测、利用或攻击；
2. 超出授权范围（scope）进行测试，包括授权书未覆盖的主机、网段、域名、业务系统；
3. 将本软件用于非法入侵、数据窃取、勒索、拒绝服务、破坏计算机信息系统等
   任何违法犯罪活动；
4. 绕过、禁用、削弱本软件内置的安全治理机制（厂商级域名黑名单、范围强制、
   审批门、留痕）以实施上述行为；
5. 违反所在国家/地区关于网络安全、数据安全、个人信息保护的全部法律法规。

## 4. 授权责任（RoE）

**对测试目标的合法授权由使用者全责。** 本软件提供范围强制（egress ACL）、
厂商黑名单、审批门等机制辅助使用者控制行为边界，但**不构成、也不替代**
使用者对目标授权的法律责任。使用者必须在测试前取得目标所有者的书面授权，
并将授权范围正确配置为任务 scope。

## 5. 免责声明

本软件按 Apache-2.0 的 "AS IS" 条款提供，不附带任何明示或默示担保。
在法律允许的最大范围内，作者及贡献者不对因使用本软件导致的任何直接或间接
损失、数据丢失、系统损坏、法律纠纷承担责任。因使用本软件产生的一切法律
责任与后果，均由使用者自行承担。

## 6. 厂商级黑名单

本软件内置政府（.gov/.gov.cn）、教育（.edu/.edu.cn）、军事（.mil）等域名的
出网黑名单（priority=1，API 层面不可禁用）。这是维护者对平台底线的工程承诺；
我们强烈建议任何衍生版本保留或加强该机制。

## 7. 漏洞披露

发现 Mr.Right 自身的安全问题（沙箱逃逸、越权、egress 绕过等），请按
[SECURITY.md](../SECURITY.md) 的流程私密披露，勿直接开公开 issue。

---

## English Summary

Mr.Right is licensed under **Apache License 2.0** (see [LICENSE](../LICENSE)).
This document is a community **Acceptable Use Policy** — it does not modify the
license.

- **Intended use**: security research, verification and training in isolated
  lab environments, or against targets for which you hold **written
  authorization**.
- **Red lines**: testing without authorization; exceeding the authorized
  scope; any unlawful intrusion, data theft, ransomware, DoS; disabling or
  bypassing the built-in safety mechanisms (vendor blacklist, scope
  enforcement, approval gate, audit trail) to do any of the above.
- **Your responsibility**: lawful authorization (Rules of Engagement) for
  every target is solely yours. The platform's guardrails assist but never
  replace your legal duty.
- **No warranty**: provided "AS IS" per Apache-2.0; users bear all legal
  consequences of their use.
- **Trademark**: Apache-2.0 §6 grants no trademark rights; the "Mr.Right"
  name and logo may not be used to name or promote derivative projects
  without separate written permission.
- **Reporting vulnerabilities in Mr.Right itself**: follow
  [SECURITY.md](../SECURITY.md) (private disclosure).
