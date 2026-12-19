# Changelog

本项目所有值得记录的变更都记在这里，格式按
Added / Changed / Fixed / Security 分节（无内容的小节省略）。

## [Unreleased]

### Added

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
- M2 阶段1加固：任意 method/header 请求、JSON 辅助、流式 body、
  取消令牌、CONNECT 隧道层、诊断补全（代理认证/CONNECT 443/
  TLS 1.3 实测、Raw TCP/UDP 真探测判定 BLOCKED）、diagnose
  报告落盘（脱敏）、tracing 日志、mock 代理集成测试
- M1 脚手架：wncl-core（配置、代理脱敏、错误分类、幂等重试、
  WnclClient get/post、基础诊断）与 wncl-cli
  （check / request / config show / diagnose）
