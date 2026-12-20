# wncl-cli

WNCL（Web-only Network Compatibility Layer，纯 Web 网络兼容层）
的命令行工具，二进制名 `wncl`。

WNCL 不是代理软件、不是 VPN、也不是通用隧道。它在受限的
Web-only 网络环境中，把应用的网络操作改造成当前环境允许的
HTTPS / HTTP/2 / WSS 通信。能力边界以仓库 README 的能力
边界表为唯一权威：
<https://github.com/Maicy0609/WNCL#readme>

## 安装

```bash
cargo install wncl-cli
```

## 使用

```bash
wncl check              # 网络环境检查（代理/TLS/HTTP2/WSS/DoH 等）
wncl request https://example.com/
wncl diagnose           # 生成脱敏诊断报告
wncl config show        # 显示生效配置与来源
wncl doh example.com    # DoH 查询（不接管系统 DNS）
wncl time               # HTTPS 时间采样估算时钟偏差
wncl completions bash   # shell 补全脚本
```

退出码：0 成功，1 检查失败或 HTTP ≥ 400，2 用法或配置错误。
代理从环境变量（`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` /
`NO_PROXY`）或配置文件读取；凭据不打印，诊断报告脱敏。
诊断中的 `BLOCKED` 是环境策略结果，不是软件故障。

## 许可证

MIT，见包内 `LICENSE`。仓库：
<https://github.com/Maicy0609/WNCL>
