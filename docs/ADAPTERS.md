# 邮件 / 数据库适配器接入说明

本文说明 WNCL 邮件与数据库适配器如何接入服务商的 HTTPS API：
环境变量、示例配置、请求/响应形状、已有的 mock 测试证据，
以及真实接入前还缺什么。

能力边界以 [README 的能力边界表](../README.md#能力边界) 为唯一
权威；本文不扩大边界。先说清两条：

- **邮件不等价于 SMTP。** 没有通用的「HTTPS 发信协议」，只有
  各服务商自己的 API。当前实现的是 Resend 风格形状
  （`POST /emails` + Bearer token）；收信、SMTP submission、
  请求形状不兼容的服务商不在范围内。
- **数据库不等价于数据库直连。** 这里没有 PostgreSQL/MySQL
  线协议，只有服务商暴露的 REST/Data API。当前实现的是
  PostgREST 风格表端点（Supabase 与裸 PostgREST 部署使用
  这种形状）；事务、任意 SQL、没有此类 API 的服务商不在
  范围内，能做什么受服务商的行级安全（RLS）与 key 的
  角色约束。

当前状态：两个适配器均已按上述形状实现，并经本地 mock
验证（见「mock 测试证据」）；**尚未用真实服务商凭据真测**，
真实接入步骤与待提供项见文末。两个适配器目前都是库 API
（`wncl-core` 门面或 `wncl-adapters` 子 crate），没有
对应的 `wncl` CLI 子命令。

## 共同规则

- **统一客户端**：适配器复用调用方传入的 `WnclClient`，
  不各自创建 HTTP Client、不各自读代理配置；代理、TLS、
  超时、重试都走统一传输层。
- **凭据只走环境变量**：token 在构造适配器时从环境变量
  读取，不落盘、不进配置文件、不进 URL。`Debug` 输出中
  token 显示为 `***`，错误信息与日志不含 token 值。
  缺失/为空/含空白或控制字符时构造直接报错，错误只点名
  变量名、不回显值。
- **endpoint 由调用方在代码中传入**，不写进
  `config.example.toml`（该文件没有邮件/数据库段，这是
  有意为之）。endpoint 校验规则：
  - 必须是绝对 `https://` URL；明文 `http://` 只允许
    loopback（`127.0.0.1` / `localhost` / `[::1]`），
    供本地 mock 与本地开发实例使用，避免把 token 明文
    发给真实主机；
  - 不得内嵌 userinfo 凭据（`https://user:pass@…` 直接
    拒绝）、不得带 fragment、不得含空白/控制字符；
  - 末尾斜杠会被去掉，适配器在其后拼路径。
- **服务商错误统一映射**：非 2xx 响应（429 除外）映射为
  `WnclError::ProviderError { status, message }`。
  message 从常见错误形状中提取（`message`、PostgREST 的
  `code`/`message`/`details`/`hint`、`error` 字符串或
  对象、`error_description` 等），经脱敏并截断到 300
  字符；非 JSON 响应体不原样回显，只报状态码。429 由
  统一客户端映射为 `WnclError::RateLimited`。
- **写请求不自动重试**：邮件发送（POST）与数据库
  insert/upsert/update（POST/PATCH）失败时直接把错误
  抛给调用方，避免「其实已执行成功」的重试造成重复
  投递/重复写入。调用方自行重试时，邮件可传幂等键
  （见下）。

## 环境变量清单

| 变量 | 必填 | 用途 | 发送方式 |
| --- | --- | --- | --- |
| `WNCL_MAIL_TOKEN` | 邮件必填 | 邮件服务商 API token | `Authorization: Bearer <token>` |
| `WNCL_DB_API_KEY` | 数据库必填 | 数据库 REST API key | `apikey: <key>` 头，且默认同时作 Bearer |
| `WNCL_DB_BEARER_TOKEN` | 可选 | 独立的 Bearer token（如用户 JWT） | `Authorization: Bearer <token>`；未设置或为空时回退为 `WNCL_DB_API_KEY`（Supabase 的常见模式） |

变量名可由调用方改名：`MailAdapter::with_token_env` /
`DatabaseAdapter::with_token_envs` 接受自定义变量名，
上表是 `from_env` 的默认名（常量 `MAIL_TOKEN_ENV` /
`DB_API_KEY_ENV` / `DB_BEARER_ENV`）。

设置方式（占位符替换为真实值；真实值不要写进仓库、配置
文件或聊天记录）：

```bash
export WNCL_MAIL_TOKEN='<provider-api-token>'
export WNCL_DB_API_KEY='<db-api-key>'
# 仅当 Bearer 与 apikey 不同（如用户 JWT）时才需要：
export WNCL_DB_BEARER_TOKEN='<db-bearer-token>'
```

```powershell
$env:WNCL_MAIL_TOKEN = '<provider-api-token>'
$env:WNCL_DB_API_KEY = '<db-api-key>'
```

## 邮件适配器（`MailAdapter`）

### 接入形状

- endpoint 是服务商的发信 URL，例如 Resend 的
  `https://api.resend.com/emails`。形状兼容的服务商
  （同为 `POST` + Bearer + 下述 JSON 字段）可直接把
  endpoint 换成其发信 URL；字段名或鉴权方式不同的
  服务商需要新适配器，不能靠改配置凑。
- 发信域名/发件地址通常需先在服务商侧完成验证
  （SPF/DKIM 等），以服务商文档为准；WNCL 不做域名
  验证，也不保证投递率。

### 请求形状

`POST <endpoint>`，头：`Authorization: Bearer <token>`、
`Accept: application/json`；用
`send_with_idempotency_key` 时另加 `Idempotency-Key`
头（键长 1..=256、无空白/控制字符；是否真正去重取决于
服务商是否支持该头）。JSON body 由 `MailMessage` 生成，
空的可选字段省略而不是发 `null`：

```json
{
  "from": "WNCL <noreply@example.com>",
  "to": ["user@example.org"],
  "cc": ["cc@example.org"],
  "bcc": ["bcc@example.org"],
  "reply_to": "reply@example.com",
  "subject": "hello",
  "text": "body text",
  "html": "<p>body text</p>"
}
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `from` | 是 | 裸地址或 `Name <addr@example.com>` |
| `to` | 是 | 至少一个收件人 |
| `cc` / `bcc` | 否 | 与 `to` 合计收件人上限 50 |
| `reply_to` | 否 | 单个地址 |
| `subject` | 是 | 上限 998 字符，不得含 CR/LF |
| `text` / `html` | 至少一个 | 两者合计上限 1 MiB |

发送前本地校验（不满足直接报 `InvalidConfig`、不发请求）：
地址浅校验（含 `@`、域名含 `.`、无空白/控制字符/CR/LF，
防头注入；可投递性以服务商为准）、上述数量与大小上限。

### 响应形状

2xx 视为服务商已接受，返回 `MailReceipt { id, status }`：
`id` 依次从响应 JSON 的 `id`、`message_id`、`data.id`
提取；三处都没有时 `id` 为 `None`，但这仍是成功，
不要因此重发。非 2xx 按「共同规则」映射为
`ProviderError`（429 为 `RateLimited`）。

### 示例代码

```rust
use wncl_core::{MailAdapter, MailMessage, WnclClient, WnclConfig};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    // token 从 WNCL_MAIL_TOKEN 环境变量读取，不写进代码。
    let mail = MailAdapter::from_env(client, "https://api.resend.com/emails")?;
    let message = MailMessage::new(
        "WNCL <noreply@example.com>",
        vec!["user@example.org".to_string()],
        "hello",
    )
    .with_text("body text");
    // 重试场景用 send_with_idempotency_key(&message, "<key>")。
    let receipt = mail.send(&message).await?;
    println!("status={} id={:?}", receipt.status, receipt.id);
    Ok(())
}
```

## 数据库适配器（`DatabaseAdapter`）

### 接入形状

- endpoint 是 REST 基址，例如 Supabase 的
  `https://<project>.supabase.co/rest/v1`（`<project>`
  为占位符），适配器在其后拼 `/{table}`。
- 每个请求带双头：`apikey: <WNCL_DB_API_KEY>` 与
  `Authorization: Bearer <WNCL_DB_BEARER_TOKEN 或
  WNCL_DB_API_KEY>`，另加 `Accept: application/json`。
- key 的角色决定权限面：例如 Supabase 的 anon key 受
  RLS 约束、service_role key 通常可绕过 RLS（以服务商
  文档为准）。WNCL 不区分角色、只透传凭据；选哪种 key、
  RLS 策略怎么写，是接入方的责任。能用受 RLS 约束的
  key 就不要用高权限 key。

### 请求/响应形状

表名与列名只允许普通标识符 `[A-Za-z_][A-Za-z0-9_]*`
（长度 ≤ 63），防止突破 URL 路径；schema 限定名/引号名
请在服务商侧用 search path 或视图解决。过滤值经
percent-encode，不能夹带额外查询参数（PostgREST 语法
字符 `* , ( )` 保留，如 `in.(1,2)`、`like` 模式；
值本身含逗号时需按 PostgREST 规则加引号 `"a,b"`）。

| 操作 | 方法与路径 | 关键头/参数 | 返回 |
| --- | --- | --- | --- |
| `select` | `GET /{table}?select=…&col=op.value&order=…&limit=…&offset=…` | — | 行数组 `Vec<Value>` |
| `select_with_count` | 同上 | `Prefer: count=exact` | `QueryResult { rows, total }`，`total` 解析自 `Content-Range`（如 `0-24/137` → 137；`0-24/*` → `None`） |
| `insert` | `POST /{table}` | `Prefer: return=representation` 或 `return=minimal` | returning 时为插入行数组，否则空数组（服务商 201 无 body） |
| `upsert` | `POST /{table}`，可选 `?on_conflict=列` | `Prefer: resolution=merge-duplicates,return=…` | 同 insert |
| `update` | `PATCH /{table}?col=op.value` | `Prefer: return=…`；body 必须是 JSON 对象 | returning 时为更新行数组，否则空数组 |
| `delete` | `DELETE /{table}?col=op.value` | `Prefer: return=…` | returning 时为删除行数组，否则空数组 |

查询构造（`TableQuery`）：`select("id,title")`（缺省全部
列）、过滤助手 `eq/neq/gt/gte/lt/lte/like/ilike`
（`like` 用 `*` 作通配符，PostgREST 拼写）、`is_null`、
`in_list`、原始表达式逃生口 `filter(col, "gte.18")`、
`order_by(col, ascending)`、`limit`（1..=10000）、
`offset`。`build_url` 可在发送前查看将要请求的完整 URL。

安全护栏（本地校验，不满足不发请求）：

- **无过滤的 update/delete 直接拒绝**：必须至少给一个
  过滤条件；真要动全表请显式写恒真过滤（如 `id=gt.0`），
  让意图出现在代码里。
- 写 body 必须是单个行对象或行对象数组，批量
  1..=1000 行。
- 响应行解析：JSON 数组即行集；单个对象视为一行；
  空 body（minimal 返回）视为空数组；其他形状报
  `Transport` 错误。

### 示例代码

下游 crate 需要 `serde_json` 依赖来构造行数据。

```rust
use wncl_core::database::TableQuery;
use wncl_core::{DatabaseAdapter, WnclClient, WnclConfig};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    // 凭据从 WNCL_DB_API_KEY（可选 WNCL_DB_BEARER_TOKEN）读取。
    let db = DatabaseAdapter::from_env(
        client,
        "https://<project>.supabase.co/rest/v1",
    )?;

    let result = db
        .select_with_count(
            &TableQuery::new("notes")
                .select("id,title")
                .eq("owner", "maicy")
                .order_by("created_at", false)
                .limit(20),
        )
        .await?;
    println!("rows={} total={:?}", result.rows.len(), result.total);

    let inserted = db
        .insert("notes", &serde_json::json!({"title": "c"}), true)
        .await?;
    println!("inserted={inserted:?}");
    Ok(())
}
```

## 示例配置汇总

配置文件里没有邮件/数据库段，endpoint 在代码中传入、
凭据在环境变量中——这是全部「配置」：

```bash
# 邮件（endpoint 示例：https://api.resend.com/emails，代码中传入）
export WNCL_MAIL_TOKEN='<provider-api-token>'

# 数据库（endpoint 示例：https://<project>.supabase.co/rest/v1，代码中传入）
export WNCL_DB_API_KEY='<db-api-key>'
# export WNCL_DB_BEARER_TOKEN='<db-bearer-token>'   # 可选，缺省回退为 API key
```

`config.example.toml` 只管传输层（代理、超时、重试、
DoH、日志等），其注释已注明上述变量；不要把 token
写进该文件或任何落盘文件。

## mock 测试证据

以下均为本地测试（loopback mock 服务商或纯函数断言），
无外部网络、无真实凭据。计数为本文写作时仓库中的
测试个数；复现命令：
`cargo test --workspace --locked`（只看 mock 集成测试：
`cargo test -p wncl-core --test mock_adapters --locked`）。

邮件（单元 3 + 集成 2）：

- `crates/wncl-adapters/src/mail.rs` 单元测试：
  `json_shape_omits_empty_optionals`（JSON 形状、空可选
  字段省略）、`validation_rejects_injection_and_empties`
  （CR/LF 注入、坏地址、无 body、收件人超限）、
  `receipt_id_shapes`（`id` / `data.id` / 无 id 形状）。
- `crates/wncl-core/tests/mock_adapters.rs` 集成测试：
  `mail_send_against_mock`（捕获原始请求断言
  `POST /emails`、Bearer 头、幂等键头、JSON 字段，
  且 `Debug` 不含 token）、
  `mail_errors_mapped_and_missing_token`（缺环境变量
  报错点名变量；422 映射 `ProviderError` 且不泄 token）。

数据库（单元 6 + 集成 2）：

- `crates/wncl-adapters/src/database.rs` 单元测试：
  `builds_postgrest_url`、`filter_values_cannot_smuggle_parameters`
  （过滤值编码防夹带）、`rejects_bad_identifiers_and_limits`、
  `unfiltered_writes_refused`、`content_range_totals`、
  `write_body_validation`。
- `crates/wncl-core/tests/mock_adapters.rs` 集成测试：
  `database_crud_against_mock`（select_with_count /
  insert / update / upsert / delete 五个请求逐一断言
  方法、路径、双头、`Prefer` 头与 body，`Debug` 不含
  key）、`database_error_mapped_and_unfiltered_delete_refused`
  （401 PostgREST 错误形状映射 `ProviderError`；
  无过滤 delete 本地拒绝且不再发请求）。

共享层（单元 3，`crates/wncl-adapters/src/adapter.rs`）：
`endpoint_validation`（https 强制、loopback http 放行、
userinfo/fragment 拒绝）、
`provider_error_shapes_and_redaction`（错误形状提取、
脱敏、非 JSON 不回显）、`percent_encoding`。

合计与邮件/数据库直接相关的测试 16 个（单元 12 +
集成 4）。这些证据只证明请求/响应形状与本地护栏，
**不证明任何真实服务商已接通**。

## 真实接入步骤

1. **选服务商并确认形状兼容**：邮件确认是 Resend 风格
   `POST` + Bearer + `from/to/subject/text/html` 字段
   （或接受为不兼容服务商新写适配器）；数据库确认提供
   PostgREST 风格 REST/Data API。
2. **在服务商侧准备**：邮件完成发信域名验证、确定
   `from` 地址；数据库建测试表、配 RLS 策略、决定用
   哪种角色的 key（优先受 RLS 约束的）。
3. **凭据只经环境变量注入**运行环境（上表变量），
   不进仓库/配置文件/聊天记录；endpoint 作为代码参数
   传入（或由调用方自己的配置管理，但 token 不行）。
4. **先只读/最小写真测**：数据库先 `select` 一张测试表；
   邮件先给自己的测试收件箱发一封。核对返回的
   `MailReceipt.id` / 行数据与服务商控制台记录一致，
   再逐步放开写操作；写测试后清理测试数据。
5. **错误与限流演练**：故意用错收件人/无权限表触发
   `ProviderError`，确认错误信息可读且不含凭据；
   关注 429 `RateLimited` 的处理（调用方退避，
   适配器不自动重试写请求）。
6. 真测结论回填本文与 README 状态段：注明服务商、
   日期、测了哪些操作；能力边界表如需改动，同步
   README（唯一权威）。

## 待 Maicy 提供

真实接入前需要 Maicy 拍板/提供（凭据本身不要发在聊天
或文件里，只需在本机环境变量中设置好后告知已就绪）：

- 邮件：服务商选择（是否就用 Resend 形状的服务商）、
  发信 endpoint、已验证的 `from` 地址/域名、测试
  收件地址；`WNCL_MAIL_TOKEN` 已在本机环境设置。
- 数据库：服务商选择（Supabase / 裸 PostgREST / 其他）、
  REST 基址（项目 ref）、key 角色选择（anon / 用户
  JWT / service_role，及是否需要单独的
  `WNCL_DB_BEARER_TOKEN`）、可用的测试表与 RLS 现状；
  `WNCL_DB_API_KEY` 已在本机环境设置。
- 真测范围授权：允许发真实邮件/写真实表到什么程度
  （收件人、测试表、清理方式），以及真测时是否走
  当前受限出口。

在以上到位前，邮件/数据库的对外说法维持现状：
已实现并经本地 mock 验证，未真测，不声称真实服务已通。
