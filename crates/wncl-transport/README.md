# wncl-transport

WNCL（Web-only Network Compatibility Layer，纯 Web 网络兼容层）
的传输层：统一 HTTP 客户端、环境代理读取与认证、CONNECT 隧道、
WSS 长连接、网络诊断。

WNCL 不是代理软件、不是 VPN、也不是通用隧道。它在受限的
Web-only 网络环境中，把应用的网络操作改造成当前环境允许的
HTTPS / HTTP/2 / WSS 通信——**应用功能兼容层，不是 Socket
兼容层**。能力边界（什么能替代、什么不等价、什么不支持）以
仓库 README 的能力边界表为唯一权威：
<https://github.com/Maicy0609/WNCL#readme>

多数应用应依赖门面 crate `wncl-core`；只需要传输层
（客户端 / 代理 / WSS / 诊断）时才直接依赖本 crate。
代理地址、代理凭据与底层传输库类型不泄漏到公开 API。

## 使用

```toml
[dependencies]
wncl-transport = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use wncl_transport::{WnclClient, WnclConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    let resp = client.get("https://example.com/").await?;
    println!("{} ({} bytes)", resp.status, resp.body.len());
    Ok(())
}
```

代理从环境变量（`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` /
`NO_PROXY`）或配置文件读取；凭据不写入日志与诊断报告。

## 许可证

MIT，见包内 `LICENSE`。仓库：
<https://github.com/Maicy0609/WNCL>
