# Changelog

本项目所有值得记录的变更都记在这里，格式按
Added / Changed / Fixed / Security 分节（无内容的小节省略）。

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added

- M9 CI/质量：GitHub Actions CI（fmt/clippy/test/e2e/audit/MSRV，
  工具链 1.100.1 同步）、proptest 属性测试
  （脱敏不泄密、配置/脱敏解析不 panic）、API 示例
  （basic/doh）、CLI 新增 doh/time 子命令

- M5 文件适配器：`wncl-core::files` 流式下载（Range 续传处理
  206/200/416、SHA-256 校验、进度回调、`.part` 临时文件原子
  重命名、大小上限、取消保留断点）与手工构造的
  multipart/form-data 上传（整块组装、大小上限、文件名注入
  防护），复用 WnclClient 流式 API 且不泄漏 reqwest 类型；
  本地 mock server 集成测试覆盖续传/校验和不符/multipart
  线格式
- M6 WSS 传输：`WnclWebSocket` 客户端（自有 `WsMessage`/`WsOptions`，
  不泄漏 tokio-tungstenite 类型），经 CONNECT 隧道（无代理/no_proxy
  时直连）+ rustls 系统根 TLS + WebSocket 升级；心跳 ping/pong 与
  pong 超时、断线重连（默认关、显式启用、次数/指数退避有界）、
  消息 ID 请求-响应信封辅助、消息大小限制、关闭握手；
  `wncl check websocket` 改真测（已批准 echo 服务单次往返）。
  配置新增 `websocket.reconnect_initial_backoff_ms` /
  `reconnect_max_backoff_ms` / `max_message_bytes`，
  `websocket.reconnect` 默认改为 `false`（显式开启）
- M7 三个 P2 适配器（wncl-core `time` / `mail` / `database`
  模块，复用统一 WnclClient）：时间适配器从 HTTPS 响应 `Date`
  头（IMF-fixdate，兼收 RFC 850 / asctime）或 JSON 时间 API
  采样，多次采样取中位估算本地时钟偏差并报告不确定度（不等价
  于 NTP）；邮件适配器走服务商 HTTPS API（Resend 风格
  from/to/subject/text/html，token 只读环境变量
  `WNCL_MAIL_TOKEN`，不等价于 SMTP）；数据库适配器走托管
  数据库 REST/Data API（PostgREST 风格 select/filter/limit、
  insert/upsert/update/delete、`Prefer` 头，凭据只读环境变量
  `WNCL_DB_API_KEY` / `WNCL_DB_BEARER_TOKEN`，不等价于数据库
  直连）。服务商错误统一映射为 `WnclError::ProviderError`
  （脱敏截断）。时间适配器已用 example.com `Date` 头真测；
  邮件/数据库为本地 mock 实测，待维护者给服务商与凭据后真测
- M8 CLI 补全：配置文件自动发现（`--config` → `WNCL_CONFIG` →
  `./wncl.toml` → `$XDG_CONFIG_HOME/wncl/config.toml` →
  `~/.config/wncl/config.toml` → 默认值，`config show` 显示
  来源）、`diagnose --format md|json`、退出码规范
  （0 成功 / 1 检查失败或 HTTP ≥400 / 2 用法或配置错误）、
  `wncl completions <bash|zsh|fish|powershell|elvish>`
  （clap_complete）、`--help` 环境变量清单补全

- M4 Git/GitHub 适配器：Git HTTPS 调系统 git（clone/fetch/pull/
  push/status/ls-remote/rev-parse，命令构造可 dry-run 单测），
  代理与 token 只经子进程环境注入（GIT_CONFIG_* + credential
  helper 读 WNCL_GIT_TOKEN/GITHUB_TOKEN），不进 argv/URL/日志；
  ssh:// 与 git@ URL 拒绝并给出 HTTPS 替代，协议白名单只放行
  https/file。GitHub API 适配器复用 WnclClient：token 环境变量、
  Accept/API 版本头、403/429 限流映射 RateLimited、Link 分页
  解析、repo/releases 只读端点，分页 URL 校验防 token 外泄
- 项目章程 README（定位、架构、能力边界表、路线、安全要求）
- docs/DEVELOPMENT.md 开发流程与提交规范（继承 fanqie 项目规范）
- docs/ARCHITECTURE.md 架构设计（模块、统一 API、错误分类、CLI、配置）
- config.example.toml 配置示例与 rust-toolchain.toml 工具链钉版
- M3 DoH 正式适配器（`wncl-core::doh`）：JSON API 与 RFC 8484
  wire format（GET `?dns=` / POST）双编码，A/AAAA/CNAME/TXT/MX/
  NS/SOA/PTR/SRV/CAA 记录解析（含压缩指针，未知类型保留原始
  rdata）、内存 TTL 缓存（过期失效、TTL 倒计时、负答案不缓存）、
  DNS 层错误映射 `DnsError`（NXDOMAIN 作为答案返回）；复用统一
  WnclClient，默认端点取 `config.doh.endpoint`；`wncl check doh`
  改走适配器真查询。离线 fixture + 本地 mock 集成测试
- M2 阶段1加固：任意 method/header 请求、JSON 辅助、流式 body、
  取消令牌、CONNECT 隧道层、诊断补全（代理认证/CONNECT 443/
  TLS 1.3 实测、Raw TCP/UDP 真探测判定 BLOCKED）、diagnose
  报告落盘（脱敏）、tracing 日志、mock 代理集成测试
- M1 脚手架：wncl-core（配置、代理脱敏、错误分类、幂等重试、
  WnclClient get/post、基础诊断）与 wncl-cli
  （check / request / config show / diagnose）
- CI 新增 Windows job（windows-latest，工具链 1.100.1 同步：
  `cargo test --workspace --locked` + 构建 wncl-cli、`.exe`
  冒烟、上传 wncl.exe artifact）；新增 tag `v*` 触发的
  release workflow（Linux/Windows/macOS arm64 矩阵构建
  release 二进制 + 源码包、SHA-256 校验、草稿 GitHub
  Release，`contents: write` 仅 release job）
- docs/ADAPTERS.md 邮件/数据库接入文档：服务商 HTTPS API
  形状（Resend 风格发信 / PostgREST 风格 REST）、环境变量
  清单（token 只走环境不落盘）、脱敏示例配置、请求/响应
  形状、mock 测试证据（测试名与计数）、真实接入步骤与
  待维护者提供项；README 与 config.example.toml 同步链接
  与注释。纯文档，未真测真实服务商，能力边界不变
- DoH EDNS0/DNSSEC/负缓存/IDNA（`feat/doh-edns-idna`）：
  wire 查询带 OPT 记录（UDP payload size 可配、默认 1232，
  DO bit 可配），JSON 查询带 `cd`/`do` 参数；响应 OPT 解析为
  `DnsResponse::edns`（扩展 RCODE 折入 `status`），AD/CD 位
  透传；NXDOMAIN/NODATA 按 RFC 2308 负缓存（min(SOA TTL,
  SOA minimum)，无 SOA 用可配短默认 60s，上限 1h，可关）；
  Unicode 域名经 UTS #46 IDNA 转 punycode 再查询（`idna`
  1.1.0，原已在依赖树中经 `url` 引入，现为 wncl-adapters
  直接依赖，Cargo.lock 锁定）。新增 `DohQueryOptions`/
  `EdnsInfo`/`RecordType::Opt`/`encode_wire_query_with_options`
  与 `DohClient::with_dnssec_ok` 等 builder
- 文件适配器流式上传：transport 新增
  `WnclClient::request_with_body_stream`（channel 分块请求体、
  不泄漏 reqwest 类型、流不可重放故不自动重试）；
  `upload_multipart` / `upload_file_multipart` 改走有界 channel
  分块生产者，文件分块读入不再整块组装，内存与 chunk 大小
  成正比；`UploadOptions` 新增 `chunk_bytes` 与
  `expected_sha256`（单文件 part，发送前预扫描校验、流式中
  再哈希，文件被改动即中止），大小上限保留且预告
  `Content-Length`
- 文件适配器真实服务器实测（`#[ignore]` live 测试，串行限速）：
  github.com/robots.txt Range 探针 206 后整文件下载与半程
  `.part` 续传拼接 SHA-256 一致；httpbin.org/post multipart
  流式上传回显内容与校验和一致（wikipedia.org / crates.io
  实测忽略 Range 回 200，未采用）
- 通用 JSON 时间适配器：`JsonTimeSource` 可配置 endpoint +
  JSON 字段路径（点分段、数组下标、`$.` 前缀可选）+ 格式
  （Unix 秒 / Unix 毫秒 / RFC 3339 / 自动识别），
  `sample_json_with` 单采样与 `estimate_offset_json` 多采样中位
  估计与 Date 头路径共用同一 `TimeSample` / `ClockOffset`
  结构；不确定度按字段粒度如实计算（整秒 ±0.5 s、毫秒
  ±0.5 ms，叠加 RTT/2），字段缺失与非法/不合理值（秒毫秒
  混淆落在 2000–2100 之外）分别报错。CLI 新增
  `wncl time --json-url URL [--field PATH] [--format ...]
  [--samples N]`，输出补 `uncertainty_secs` 与 `source`。
  已用已批准域名 crates.io API 的 `crate.updated_at`
  （RFC 3339）实测 JSON 解析链路——那是历史时间戳、不是当前
  时钟，只验证解析不验证校时；真 JSON 校时源仍待维护者批准
  新域名或给服务商（worldtimeapi.org 已失败且不再测）
- crates.io 发布准备（未真发布）：四 crate 补齐打包元数据
  （repository/homepage/documentation/keywords/categories）、
  各 crate 独立 README、LICENSE 随包包含、`include` 白名单
  限定打包内容；新增 docs/PUBLISHING.md（发布顺序
  transport→adapters→core→cli、命令与待拍板事项）

### Changed

- DoH 行为变更：wire 查询默认带 EDNS0 OPT、JSON 查询默认带
  `cd=0&do=0`、负答案默认缓存（此前不缓存）、Unicode 域名
  不再报错而是转 punycode。`encode_wire_query` 字节不变
  （无 EDNS 的兼容入口）。`DnsResponse` 新增 `edns` 字段、
  `RecordType` 新增 `Opt` 变体：结构体字面量构造与穷尽
  match 需补齐，见 docs/MIGRATION.md

- M11 crate 拆分：wncl-transport（客户端/代理/CONNECT/WSS/
  诊断）+ wncl-adapters（DoH/Git/文件/时间/邮件/数据库），
  wncl-core 保留统一 API 门面，原路径不变；新增
  docs/SEMVER.md 与 docs/MIGRATION.md

### Fixed

- percent_decode 对非 ASCII 输入 panic（proptest 抓到，proxy 与
  connect 两处同修并去重）
- Windows 本地路径 remote（`C:\...\bare.git`）被误判为 remote
  名字遭拒（CI windows job 首跑抓到）：classify_remote 认反斜杠

- CLI 管道输出 broken pipe panic（恢复 SIGPIPE 默认行为）
- Windows CRLF 检出下 git round-trip 测试行尾归一化（CI windows job 抓到）
- release workflow macOS runner 标签 macos-14 已退役，改 macos-latest（arm64）
