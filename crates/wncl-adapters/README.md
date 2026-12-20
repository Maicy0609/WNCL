# wncl-adapters

WNCL（Web-only Network Compatibility Layer，纯 Web 网络兼容层）
的应用适配器：DoH、Git HTTPS / GitHub API、文件上传下载、
HTTPS 时间、邮件服务商 API、托管数据库 REST/Data API。

每个适配器都复用 `wncl-transport` 的统一客户端，不各自创建
HTTP Client、不各自读取代理配置。适配器把应用需求改造成
Web API 调用，**不等价于原始协议**：DoH 不接管系统 DNS、
邮件适配器不等价于通用 SMTP、时间适配器不等价于 NTP、
数据库适配器取决于服务商的 HTTPS API。能力边界以仓库
README 的能力边界表为唯一权威：
<https://github.com/Maicy0609/WNCL#readme>

多数应用应依赖门面 crate `wncl-core`（一并重导出本 crate）；
只需要适配器时才直接依赖本 crate。

## 使用

```toml
[dependencies]
wncl-adapters = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use wncl_adapters::doh::{DohClient, RecordType};
use wncl_adapters::{WnclClient, WnclConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    let doh = DohClient::new(client)?;
    let resp = doh.query("example.com", RecordType::A).await?;
    for record in &resp.answers {
        println!("{} {:?} ttl={}", record.name, record.data, record.ttl);
    }
    Ok(())
}
```

邮件 / 数据库适配器的凭据只从环境变量读取
（`WNCL_MAIL_TOKEN`、`WNCL_DB_API_KEY`，可选
`WNCL_DB_BEARER_TOKEN`），不落盘、不入日志。

## 许可证

MIT，见包内 `LICENSE`。仓库：
<https://github.com/Maicy0609/WNCL>
