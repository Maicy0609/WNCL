# Changelog

本项目所有值得记录的变更都记在这里，格式按
Added / Changed / Fixed / Security 分节（无内容的小节省略）。

## [Unreleased]

### Added

- M6 WSS 传输：`WnclWebSocket` 客户端（自有 `WsMessage`/`WsOptions`，
  不泄漏 tokio-tungstenite 类型），经 CONNECT 隧道（无代理/no_proxy
  时直连）+ rustls 系统根 TLS + WebSocket 升级；心跳 ping/pong 与
  pong 超时、断线重连（默认关、显式启用、次数/指数退避有界）、
  消息 ID 请求-响应信封辅助、消息大小限制、关闭握手；
  `wncl check websocket` 改真测（已批准 echo 服务单次往返）。
  配置新增 `websocket.reconnect_initial_backoff_ms` /
  `reconnect_max_backoff_ms` / `max_message_bytes`，
  `websocket.reconnect` 默认改为 `false`（显式开启）
- 项目章程 README（定位、架构、能力边界表、路线、安全要求）
- docs/DEVELOPMENT.md 开发流程与提交规范（继承 fanqie 项目规范）
- docs/ARCHITECTURE.md 架构设计（模块、统一 API、错误分类、CLI、配置）
- config.example.toml 配置示例与 rust-toolchain.toml 工具链钉版
- M2 阶段1加固：任意 method/header 请求、JSON 辅助、流式 body、
  取消令牌、CONNECT 隧道层、诊断补全（代理认证/CONNECT 443/
  TLS 1.3 实测、Raw TCP/UDP 真探测判定 BLOCKED）、diagnose
  报告落盘（脱敏）、tracing 日志、mock 代理集成测试
- M1 脚手架：wncl-core（配置、代理脱敏、错误分类、幂等重试、
  WnclClient get/post、基础诊断）与 wncl-cli
  （check / request / config show / diagnose）
