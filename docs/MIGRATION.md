# 迁移指南

## core 拆为门面 + transport/adapters（M11，未发布版本）

`wncl-core` 拆为门面 + 两个子 crate，下游有三种依赖方式：

```toml
# 全部功能（原有路径 wncl_core::… 不变）
wncl-core = "0.1"

# 只需传输层（客户端/代理/WSS/诊断）
wncl-transport = "0.1"

# 只需适配器（DoH/Git/文件/时间/邮件/数据库，自动带 transport）
wncl-adapters = "0.1"
```

路径对照：`wncl_core::doh` → `wncl_adapters::doh`；
`wncl_core::client` → `wncl_transport::client`，其余同理。
继续用 `wncl-core` 则无需改任何代码。

注意：诊断的 DoH 检查改为传输层 JSON 探针（适配器依赖
传输层，不能反向调用）；完整 DoH 能力仍在
`wncl_adapters::doh`，CLI `wncl doh` 不受影响。
