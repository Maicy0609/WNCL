# Changelog

本项目所有值得记录的变更都记在这里，格式按
Added / Changed / Fixed / Security 分节（无内容的小节省略）。

## [Unreleased]

### Added

- M5 文件适配器：`wncl-core::files` 流式下载（Range 续传处理
  206/200/416、SHA-256 校验、进度回调、`.part` 临时文件原子
  重命名、大小上限、取消保留断点）与手工构造的
  multipart/form-data 上传（整块组装、大小上限、文件名注入
  防护），复用 WnclClient 流式 API 且不泄漏 reqwest 类型；
  本地 mock server 集成测试覆盖续传/校验和不符/multipart
  线格式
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
