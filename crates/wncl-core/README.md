# wncl-core

WNCL（Web-only Network Compatibility Layer，纯 Web 网络兼容层）
的统一 API 门面：一个依赖拿到全部功能。

WNCL 不是代理软件、不是 VPN、也不是通用隧道。它在受限的
Web-only 网络环境中，把应用原本依赖的网络操作（Git SSH、
DNS、SMTP、NTP、数据库直连等）改造成当前环境允许的
HTTPS / HTTP/2 / WSS 通信——**应用功能兼容层，不是 Socket
兼容层**。能力边界（什么能替代、什么不等价、什么不支持）以
仓库 README 的能力边界表为唯一权威：
<https://github.com/Maicy0609/WNCL#readme>

本 crate 重导出传输层（`wncl-transport`：统一客户端、代理 /
CONNECT、WSS、诊断）与应用适配器（`wncl-adapters`：DoH、
Git/GitHub、文件、时间、邮件、数据库）。只需要其中一层时
可直接依赖子 crate。应用只调用 WNCL 的统一 API，不感知
代理地址、代理认证与底层传输细节。

## 使用

```toml
[dependencies]
wncl-core = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use wncl_core::{WnclClient, WnclConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    let resp = client.get("https://example.com/").await?;
    println!("{} ({} bytes)", resp.status, resp.body.len());
    Ok(())
}
```

更多示例见包内 `examples/`（`basic`、`doh`）。

## 许可证

MIT，见包内 `LICENSE`。仓库：
<https://github.com/Maicy0609/WNCL>
