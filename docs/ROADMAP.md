# WNCL 路线图

从 0 到完整实现（全部模块 P0–P2 + 发布）的计划表。
每条分支走 docs/DEVELOPMENT.md 的完整流程：分支开发 →
门禁（fmt / clippy / test，涉真二进制加 e2e）→ 另一 Agent
交叉检查 → 经批准合并 `master` → 清理分支。

状态标记：✅ 已完成 · 🔄 进行中 · ⏳ 待做。
完成一条更新一条，状态与实际提交不一致视为文档漂移。

| # | 阶段 / 分支 | 内容 | 验收标准 | 状态 |
|---|---|---|---|---|
| M0 | bootstrap | 章程、开发规范、架构文档、配置示例、工具链钉版 | bootstrap 提交 + `baseline-2026-12-19` tag | ✅ |
| M1 | `feat/scaffold` | workspace 两 crate、配置、代理脱敏、错误分类、重试、WnclClient get/post、基础诊断、CLI check/request/config | 门禁全绿 + 沙箱真跑 `wncl check` 复现实测 | ✅ |
| M2 | `feat/stage1-hardening` | mock 代理测试（407/CONNECT）、流式 body、取消、任意 method/header、JSON 辅助、诊断补全（代理认证、CONNECT 443、TLS 版本、BLOCKED 判定）、diagnose 报告落盘、tracing 日志 | 阶段 1 验收：HTTP/HTTPS/HTTP2 经代理全通，报告脱敏 | ✅ |
| M3 | `feat/doh-adapter` | DoH 正式适配器：JSON + RFC 8484、记录类型、TTL 缓存 | 离线 fixture 测试 + 真查询通 | ✅ |
| M4 | `feat/git-adapter` | Git HTTPS（调系统 git、凭据走环境/askpass 不嵌 URL）+ GitHub API 适配器（token 环境变量、限流处理） | 真仓库 clone/fetch/push 通 | ✅ |
| M5 | `feat/file-adapter` | 文件下载（Range 续传、校验和、进度）+ 上传（multipart） | 大文件断点续传实测 | ✅ |
| M6 | `feat/websocket-transport` | 自写 CONNECT 隧道层 + WSS 心跳/重连/消息 ID/大小限制，`check websocket` 真测 | 长连接稳定、断线自动恢复会话 | ✅ |
| M7 | `feat/time-mail-db-adapters` | 时间 API、邮件服务商 HTTPS API、托管数据库 REST/Data API 三个 P2 适配器 | 各自真实服务实测（邮件/数据库需维护者给服务商与凭据） | ✅ |
| M8 | `feat/cli-complete` | 配置文件自动发现、diagnose 报告导出、退出码规范、shell 补全 | CLI 命令表全部落地 | ✅ |
| M9 | `chore/ci-quality` | GitHub CI（fmt/clippy/test/e2e/audit）、cargo audit、配置与脱敏 fuzz、MSRV 验证、API 文档与示例 | 本地门禁全绿、audit 本地核查；CI 全绿待推送后验证 | ✅ |
| M10 | `release/v0.1.0` | 本地 release 分支、CHANGELOG 归档、本地 tag、Linux 二进制+源码包（GitHub 建仓/推送/Release 待维护者审核，Windows 交叉编译待工具链） | 本地 v0.1.0 就绪 | ✅ |
| M11 | `refactor/crate-split` | API 稳定后拆 `wncl-transport`/`wncl-adapters`、semver 承诺、迁移指南 | 下游项目可直接依赖 | ✅ |
| M5+ | `feat/file-streaming-real` | multipart 流式上传（分块生产者、预扫描校验和、大小上限）+ 真实 Range 续传与 multipart 上传实测 | github.com Range 206 续传拼接校验和一致、httpbin.org 回显校验和一致（live 测试 ignore、串行限速） | 🔄 本分支待审批合并 |

口径：

- v0.1 MVP（代理、HTTP/1.1+2、TLS、DoH、错误重试、WSS、
  Git、文件、完整诊断）= M1–M6 + M9 + M10。
- M7 为 P2 补全，M11 为 v1.0 稳定化。
- 最重的两块是 M2 诊断补全与 M6 CONNECT 隧道层。
