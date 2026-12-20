# WNCL 架构设计

本文档登记 WNCL 的模块划分、统一 API、错误分类、CLI 与配置
设计。能力边界以 README 的能力边界表为唯一权威；本文档与
实现不一致时，先改实现或先改本文档，不留漂移。

## 模块规划

| 模块 | 职责 | 优先级 |
| --- | --- | --- |
| ProxyManager | 读取并管理 HTTP/HTTPS 代理配置、认证 | P0 |
| HttpTransport | HTTP/1.1、HTTP/2 请求 | P0 |
| Diagnostic | 代理、TLS、DNS、HTTP/2 连通性检测 | P0 |
| RetryManager | 超时、退避重试、错误分类 | P0 |
| DoH Adapter | 应用内部通过 HTTPS 查询 DNS | P1 |
| Git Adapter | Git HTTPS 操作、仓库认证 | P1 |
| File Adapter | HTTPS 文件上传、下载 | P1 |
| WebSocket Transport | WSS 双向消息、心跳和重连 | P1 |
| Time Adapter | HTTPS 时间 API | P2 |
| Mail Adapter | 邮件服务商 HTTPS API | P2 |
| Database Adapter | 支持托管数据库提供的 REST/Data API | P2 |

M7 三个 P2 适配器已落地为 `wncl-core` 的 `time` / `mail` /
`database` 模块，共享 `adapter` 内部 helper（endpoint 校验：
HTTPS 必需、明文 HTTP 仅 loopback mock/dev；凭据只读环境变量；
服务商错误脱敏截断后映射为 `WnclError::ProviderError`）：

- Time：`Date` 头（IMF-fixdate，兼收 RFC 850 / asctime）或
  JSON 时间 API 采样（`JsonTimeSource` 可配置 endpoint +
  字段路径 + Unix 秒/毫秒/RFC 3339 格式），串行限速、多次
  取中位，报告偏差与不确定度（按字段粒度如实计算）；
  不等价于 NTP，不改系统时钟。JSON 字段必须是服务商当前
  时钟，历史时间戳（如记录的 `updated_at`）只能验证解析、
  不能校时。
- Mail：Resend 风格 `POST {from,to,subject,text,html}` +
  Bearer token（`WNCL_MAIL_TOKEN`），可选幂等键；POST 不自动
  重试防重复投递；不等价于 SMTP。
- Database：PostgREST 风格表端点（select/filter/order/limit、
  insert/upsert/update/delete、`Prefer` 返回与计数），
  `apikey` + Bearer 双头（`WNCL_DB_API_KEY` /
  `WNCL_DB_BEARER_TOKEN`）；表/列名限普通标识符，无过滤的
  update/delete 直接拒绝；不等价于数据库直连，无事务与
  任意 SQL。

时间适配器已真测（example.com `Date` 头）；邮件/数据库
只有本地 mock 实测，真实服务验证待维护者给服务商与凭据。

M11 后四个 crate：`wncl-core`（统一 API 门面）+
`wncl-transport`（客户端/代理/WSS/诊断）+ `wncl-adapters`
（应用适配器，依赖 transport）+ `wncl-cli`。Workspace 只是
代码组织方式，最终可编译成一个 CLI 二进制文件，不拆微服务。

## 技术栈

成熟库优先，不自己实现 HTTP、TLS 或 WebSocket 协议。

| 依赖 | 用途 |
| --- | --- |
| tokio | 异步运行时 |
| reqwest | HTTP/1.1、HTTP/2、代理（rustls） |
| tokio-tungstenite | WebSocket/WSS |
| rustls | TLS 实现 |
| serde + toml | 配置文件 |
| tracing | 日志与诊断 |
| thiserror | 错误类型 |
| clap | CLI 参数解析 |

Rust 2024 Edition；工具链钉版见 docs/DEVELOPMENT.md，
MSRV 按最终依赖版本锁定，不一开始追求复杂异步抽象。

已知隐藏工作量：`tokio-tungstenite` 不支持 HTTP 代理，
WSS 过代理需在连接层自写 CONNECT 隧道
（连代理 → CONNECT + Proxy-Authorization → TLS → WS 升级），
归 `wncl-core` 连接层，不等阶段 3 才发现。
M6 已落地：`wncl-core::websocket::WnclWebSocket`（自有
`WsMessage`/`WsOptions`，不泄漏 tokio-tungstenite 类型）经
CONNECT 隧道（无代理或命中 `NO_PROXY`/loopback 时直连）+
rustls 系统根 TLS + WS 升级；心跳 ping/pong（由 `recv()` 驱动）
与 pong 超时、断线重连（默认关、显式启用、次数与指数退避
有界、发送失败不静默重放）、消息 ID 请求-响应信封
（`{"id":N,"payload":"..."}`，无关消息缓冲不丢）、消息大小
限制与关闭握手。`wncl check websocket` 真连已批准 echo 服务
单次往返验证。WSS 仍只用于已获准的应用消息服务，
不做任意转发。

## 统一 API

核心提供统一客户端，Adapter 只调用它，不各自建 Client、
不各自读代理配置：

```rust
pub struct WnclClient { /* 内部持有传输实现，不泄漏其类型 */ }

impl WnclClient {
    pub async fn get(&self, url: &str) -> Result<WnclResponse, WnclError>;
    pub async fn post(&self, url: &str, body: Vec<u8>)
        -> Result<WnclResponse, WnclError>;
}
```

- 公开 API 不返回 `reqwest::Response` 等底层类型；
  `WnclResponse` 自带状态码、HTTP 版本、响应头与限长
  流式 body。
- 正式实现含请求超时、响应大小限制、错误分类、取消机制
  与重试策略。
- 重试只针对幂等或可重放的请求；POST 可能已在服务端
  执行成功，不得无条件重试。

DoH Adapter（`wncl-core::doh`，M3）是第一个正式 Adapter，
只调用统一客户端、不自建 Client、不自读代理：

- 双编码：JSON API（`application/dns-json`）与 RFC 8484 wire
  format（`application/dns-message`，GET `?dns=` base64url 或
  POST）；wire POST 因 DNS 查询可重放由 Adapter 按统一重试
  策略重试，其余走客户端的幂等重试。
- 记录类型 A/AAAA/CNAME/TXT/MX/NS/SOA/PTR/SRV/CAA 结构化
  解析（含压缩指针），未知类型保留原始 rdata 不丢弃。
- 内存 TTL 缓存以（规范化域名, 记录类型, DO, CD）为键，
  过期失效、命中时 TTL 倒计时；NXDOMAIN/NODATA 按
  RFC 2308 负缓存（min(SOA TTL, SOA minimum)，无 SOA 用
  可配短默认，上限 1h）。
- EDNS0：wire 查询带 OPT（UDP payload size 默认 1232、
  DO bit 可配），JSON 查询带 `cd`/`do` 参数；响应 OPT
  （扩展 RCODE/版本/DO）与 AD/CD 位透传到 `DnsResponse`，
  不做本地 DNSSEC 验证。Unicode 域名经 UTS #46 IDNA
  转 punycode 后查询。
- DNS 层失败（端点非 200、报文畸形、SERVFAIL 等 rcode）
  映射 `DnsError`；NXDOMAIN 是确定性答案、作为响应返回；
  传输层失败保留原错误分类。默认端点取
  `config.doh.endpoint`，`wncl check doh` 经 Adapter 真查询。

## 错误分类

| 错误类型 | 处理策略 |
| --- | --- |
| ProxyAuthentication | 检查代理认证信息，不自动反复重试 |
| ProxyUnavailable | 指数退避重试 |
| ConnectTimeout | 检查代理连接及目标服务 |
| TlsError | 检查证书链、TLS 配置 |
| HttpStatus | 根据状态码决定是否重试 |
| ProviderError | 服务商 API 拒绝（邮件/数据库/时间），消息已脱敏截断；5xx 可重试（非幂等请求仍不自动重试） |
| RateLimited | 遵循 Retry-After |
| DnsError | 检查 DoH 服务及响应 |
| WebSocketClosed | 根据业务协议决定是否重连 |

## CLI 设计

第一版优先把诊断能力做完整：把已实测的网络特性固化为
项目功能，而不是每次手动写脚本。

| 命令 | 功能 |
| --- | --- |
| `wncl check` | 完整网络能力检测 |
| `wncl check proxy` | 检测代理和认证 |
| `wncl check tls` | TLS 握手测试 |
| `wncl check http2` | HTTP/2 测试 |
| `wncl check websocket` | WebSocket 连通性测试 |
| `wncl check doh` | DoH 查询测试 |
| `wncl request URL` | 通过 WNCL 发送 HTTP 请求 |
| `wncl config show` | 查看脱敏后的配置（含来源路径） |
| `wncl doh NAME` | DoH 查询（WNCL 内部） |
| `wncl time [URL]` / `wncl time --json-url URL [--field PATH] [--format auto\|unix-seconds\|unix-millis\|rfc3339] [--samples N]` | HTTPS Date 头或 JSON 字段时间采样，报告偏差与不确定度 |
| `wncl completions SHELL` | shell 补全脚本 |
| `wncl diagnose` | 生成完整诊断报告（`--format md\|json`，`--output PATH` 落盘、拒绝覆盖） |
| `wncl completions <shell>` | 输出 shell 补全脚本（bash/zsh/fish/powershell/elvish） |

退出码规范（脚本可依赖，`--help` 同步登记）：

| 退出码 | 含义 |
| --- | --- |
| 0 | 成功（`BLOCKED`/`UNAVAILABLE` 是环境判定，不单独导致非零） |
| 1 | 检查失败、`request` 收到 HTTP 状态 ≥400、或传输失败 |
| 2 | 用法错误（clap 参数错误）或配置错误（文件缺失/非法） |

环境变量清单：`HTTPS_PROXY`/`https_proxy`、`HTTP_PROXY`/
`http_proxy`、`ALL_PROXY`/`all_proxy`、`NO_PROXY`/`no_proxy`
（代理，`network.proxy_from_env = false` 时忽略）、
`WNCL_CONFIG`（配置文件路径，被 `--config` 覆盖）、
`WNCL_LOG`（日志 filter，覆盖 `logging.level`）。

`wncl check` 预期输出形态（`BLOCKED` 是环境策略结果，
不误报成软件故障）：

```text
WNCL Network Diagnostics

[PASS] HTTP Proxy
[PASS] Proxy Authentication
[PASS] HTTPS Request
[PASS] HTTP CONNECT :443
[PASS] TLS 1.3
[PASS] HTTP/2
[PASS] WebSocket Upgrade
[PASS] DoH Query

[BLOCKED] Raw TCP
[BLOCKED] Raw UDP
[BLOCKED] ICMP
[UNAVAILABLE] HTTP/3

Summary: 8 passed, 3 blocked, 1 unavailable
```

实际输出随环境而变（例如 Raw UDP 可能被拦截器代答而报 PASS、
ICMP 无权限报 UNAVAILABLE）；上例是形态示意，不是固定计数。

注意 fake-IP 环境下直连 TCP 的 connect 可能假成功，
`BLOCKED` 判定须靠读策略消息与超时分类，不能只看
connect 结果。

## 配置

支持环境变量自动发现，同时允许 TOML 显式配置，
示例见仓库根目录 `config.example.toml`。

配置文件发现顺序（先命中者生效，`config show` 显示来源）：
`--config PATH` → `WNCL_CONFIG` → `./wncl.toml` →
`$XDG_CONFIG_HOME/wncl/config.toml` →
`~/.config/wncl/config.toml` → 内置默认值。
`--config` / `WNCL_CONFIG` 指向不存在的文件是配置错误
（退出码 2），不静默回退默认值。

安全要求：代理密码、API Token 不写入示例配置、日志或
诊断报告；优先从环境变量读取，必要时使用系统凭据存储。
诊断报告对 URL 凭据、Authorization 头与敏感查询参数脱敏。

## 环境基线（2026-12-19 沙箱实测）

- 放行：经出口代理的 HTTP（仅 80）/ HTTPS CONNECT（仅 443）、
  HTTP/2、DoH、WSS（CONNECT 443 内升级）、七个 HTTP 方法。
- 不放行：直连原始 TCP（回策略消息，M2 真探测复现）、ICMP；
  HTTP/3 不可用。直连 UDP DNS 查询到 1.1.1.1:53 有应答
  （M2 实测，疑似拦截器代答），不证明通用 UDP 可用。
- 系统 DNS 返回 fake-IP，不是真实地址。

阶段 1 的验收就是在该环境中用 `wncl check` 复现以上结果。
