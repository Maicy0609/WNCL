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

## DoH EDNS/DNSSEC/负缓存/IDNA（未发布版本）

查询 API（`DohClient::query` 等）签名不变，新增 builder：
`with_dnssec_ok` / `with_checking_disabled` /
`with_edns_udp_payload_size` / `with_options(DohQueryOptions)` /
`with_negative_caching` / `with_default_negative_ttl`。

需下游注意的变更：

- `DnsResponse` 新增 `edns: Option<EdnsInfo>` 字段，
  `RecordType` 新增 `Opt` 变体——结构体字面量构造与穷尽
  `match` 需补齐（其余用法不受影响）。
- wire 查询默认带 EDNS0 OPT、JSON 查询默认带 `cd=0&do=0`；
  `encode_wire_query` 仍产生无 EDNS 的旧字节。
- NXDOMAIN/NODATA 默认负缓存（RFC 2308），可用
  `with_negative_caching(false)` 恢复旧行为。
- Unicode 域名（如 `münchen.de`）自动转 punycode 查询，
  此前直接报错。
