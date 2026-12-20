# WNCL

**Web-only Network Compatibility Layer（纯 Web 网络兼容层）**

WNCL 不是传统代理软件，也不是 VPN，更不是通用隧道。它在受限的
Web-only 网络环境中，把应用原本依赖的网络操作改造成当前环境允许的
HTTPS、HTTP/2 与 WebSocket/WSS 通信：不试图恢复被禁止的原始
TCP/UDP 出口，而是让应用通过 Web API 完成可替代的功能。

核心定位：**应用功能兼容层，不是 Socket 兼容层。**
不要为了让 `TcpStream::connect()` 能工作，把项目方向变成绕过出口
策略的通用隧道。

## 架构

```text
应用层（Git / 文件传输 / API / 时间 / 邮件 / 数据服务）
        │
WNCL API（统一接口层：请求、响应、流式传输、错误、超时、取消）
        │
HTTP Transport（HTTP/1.1 · HTTP/2）   WSS Transport（双向消息 · 心跳 · 重连）
        │
Proxy / TLS / Connection Manager（环境代理认证 · TLS · 连接池 · 超时 · 重试）
        │
受限出口代理（HTTP / HTTPS · CONNECT 443 · 已获准的 WebSocket 服务）
```

应用不直接感知代理地址、代理认证和底层传输细节，只调用 WNCL 的
统一 API。每个 Adapter 不得各自创建 HTTP Client 或各自读取代理
配置，否则连接复用与错误处理无法统一。

详细设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，
开发流程见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)，
邮件/数据库服务商接入见 [docs/ADAPTERS.md](docs/ADAPTERS.md)。

## Crate 结构

`wncl-core` 是统一 API 门面；`wncl-transport` 提供客户端/
代理/CONNECT/WSS/诊断，`wncl-adapters` 提供 DoH/Git/文件/
时间/邮件/数据库适配器，`wncl-cli` 是命令行。下游可只依赖
子 crate，见 docs/MIGRATION.md。

## 能力边界

| 原始应用需求 | WNCL 的替代方案 | 是否等价 |
| --- | --- | --- |
| Git SSH | Git HTTPS | 对常规 Git 操作基本够用 |
| DNS 查询 | DoH | 查询功能可替代，不接管系统 DNS |
| SMTP 发信 | 邮件服务商 HTTPS API | 不等价于通用 SMTP |
| NTP | HTTPS 时间 API | 不等价于完整 NTP |
| PostgreSQL/MySQL | 数据库 REST/Data API | 取决于服务商 |
| 普通 TCP Socket | HTTP API 或专用 Web 服务 | 无通用替代 |
| UDP/QUIC | 官方 HTTPS API 或获批服务 | 无通用替代 |
| WireGuard | 无直接替代 | 不支持 |

注意：

- DoH Adapter 只负责 WNCL 自己的 DNS 查询，不接管操作系统 DNS。
  支持 EDNS0（OPT/DO）、DNSSEC AD/CD 标志透传（不做本地
  验证，AD 只代表解析器断言）、RFC 2308 负缓存与 IDNA
  Unicode 域名转 punycode。
- 数据库、邮件等适配器必须有对应服务商的 HTTPS API，
  不能把 HTTPS 当成通用协议转换器。
- WebSocket 长连接仅用于已获准的应用消息服务，
  不作为任意 TCP/UDP 的转发通道。
- 诊断输出中的 `BLOCKED` 是环境策略结果，不是软件故障，
  不得误报。

本表是能力边界的唯一权威：改了行为却没同步本表的提交视为未完成
（见 docs/DEVELOPMENT.md）。

## 路线

- **阶段 1**：基础 Web 链路——代理读取与认证、HTTP/1.1、HTTP/2、
  TLS、统一错误处理，`wncl check` 在受限沙箱中复现实测结果。
- **阶段 2**：应用适配器——DoH、Git HTTPS、GitHub API、
  文件上传下载，复用同一个 WNCL Client。
- **阶段 3**：WSS 长连接——连接管理、心跳、断线重连、消息 ID、
  超时与消息大小限制。
- **阶段 4**：兼容层完善——邮件、时间、托管数据库适配器，
  配置、诊断报告、文档与集成测试。

v0.1 MVP：单一 Rust CLI + 可复用核心库（`wncl-core` + `wncl-cli`；
transport 与 adapters 先做 core 内的模块，API 稳定后再拆 crate）。

当前状态：M1–M11 已在本地落地（CI 只落盘、未推送，待审核后验证）（统一客户端、诊断、DoH、Git/GitHub、
文件、WSS、时间/邮件/数据库适配器、CLI 补全、CI/质量），
进度见 [docs/ROADMAP.md](docs/ROADMAP.md)。邮件/数据库适配器
已按服务商 HTTPS API 形状实现并经本地 mock 验证，真实服务商
凭据到位后还需真测；能力边界表不变。接入说明（环境变量、
请求/响应形状、mock 证据、待提供项）见
[docs/ADAPTERS.md](docs/ADAPTERS.md)。

## 安全

- 代理密码、API Token 不写入示例配置、日志或诊断报告；
  优先从环境变量读取，必要时使用系统凭据存储。
- 适配器凭据环境变量：邮件 `WNCL_MAIL_TOKEN`，数据库
  `WNCL_DB_API_KEY`（可选 `WNCL_DB_BEARER_TOKEN`）；endpoint
  由调用方传入代码，不写进配置文件。邮件/数据库适配器
  必须有对应服务商的 HTTPS API，无凭据时只有本地 mock
  验证，不声称真实服务已通。详见
  [docs/ADAPTERS.md](docs/ADAPTERS.md)。
- 诊断报告必须对 URL 中的凭据、Authorization 请求头和
  敏感查询参数脱敏。
- 重试只针对幂等或可重放的请求；POST 可能已在服务端执行成功，
  不得无条件重试。
