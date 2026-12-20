# crates.io 发布手册

> 状态：**尚未发布**。本文是发布准备与操作手册；真正执行
> `cargo publish`（不带 `--dry-run`）前必须经维护者 Maicy
> 明确拍板。crates.io 上的版本一经发布**不能删除、只能 yank**，
> 且 crate 名先到先得，发布即永久占用。

## 要发布的 crate 与顺序

四个 crate 同版本号（workspace 统一 `version`，见
docs/SEMVER.md），按内部依赖拓扑序逐个发布：

| 顺序 | crate | 内部依赖 |
| --- | --- | --- |
| 1 | `wncl-transport` | 无 |
| 2 | `wncl-adapters` | `wncl-transport` |
| 3 | `wncl-core` | `wncl-adapters`、`wncl-transport` |
| 4 | `wncl-cli`（二进制 `wncl`） | `wncl-core` |

顺序不能颠倒：crates.io 要求依赖先在注册表中存在，
`cargo publish` 的 verify 构建会从注册表解析依赖。
每发完一个，等 crates.io 索引传播（在 crates.io 页面或
`cargo search <crate>` 能看到新版本）再发下一个；若下一个的
dry-run 仍报依赖不存在，多半是索引未传播，等一会儿重试，
不要改版本号绕过。

2026-12-20 实测：四个 crate 名在 crates.io 均未被占用
（API 返回 404）。名字在真正发布前不保留，拖久了有被抢注
风险。裸名 `wncl` 当时也未被占用——是否要占它（例如未来
门面 crate 改名或加一个转发 crate）待 Maicy 拍板，当前
方案不发布 `wncl`。

## 发布前检查清单

1. 本分支已按 docs/DEVELOPMENT.md 流程审批合并 `master`，
   GitHub 仓库 <https://github.com/Maicy0609/WNCL> 已公开且
   CI 全绿（`repository` / `homepage` 元数据指向该仓库，
   仓库未公开时 crates.io 页面链接会 404）。
2. 版本号定版：workspace `version`、内部 path 依赖的
   `version`（共 4 处：adapters→transport、
   core→adapters、core→transport、cli→core）、各 crate
   README 里的版本示例、CHANGELOG 归档，四处同步。
   注意本地 tag `v0.1.0` 指向打包元数据落地之前的提交；
   若以 0.1.0 发布，打包内容与 tag 不完全一致，需 Maicy
   决定是接受、重打 tag，还是 bump 到新版本再发。
3. 门禁全绿：

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
   ```

4. 逐 crate 核对打包清单，确认只有源码、README、LICENSE，
   没有 `target/`、`dist/`、报告或凭据文件：

   ```bash
   cargo package -p wncl-transport --list --locked
   cargo package -p wncl-adapters  --list --locked
   cargo package -p wncl-core      --list --locked
   cargo package -p wncl-cli       --list --locked
   ```

   各 crate 的 `Cargo.toml` 用 `include` 白名单限定打包
   内容；新增 `build.rs`、资源文件等非 `src/` 文件时必须
   同步扩展 `include`，否则会被静默漏打包。每个 crate 下
   有一份 `LICENSE` 副本随包发布（同时写 `license` 与
   `license-file` 会触发 cargo manifest 警告，故不用
   `license-file` 指向仓库根）；改仓库根 `LICENSE` 时
   必须同步四份副本，可用
   `for d in crates/*/; do cp LICENSE "$d"; done`。
5. 工作树干净（`git status` 无改动），发布命令不带
   `--allow-dirty`。

## dry-run 能验证到什么程度

- `wncl-transport` 无内部依赖，发布前即可完整验证：
  `cargo publish -p wncl-transport --dry-run --locked`
  会打包并从包内源码构建一遍。
- 其余三个 crate 在上游 crate 发布之前，连打包阶段都过不了：
  `cargo publish --dry-run` 与 `cargo package --no-verify`
  都会在准备上传时因注册表里没有其内部依赖
  （`no matching package named wncl-transport found`，以此类推）
  而失败——这是预期的，不代表打包有问题，本地
  `[patch.crates-io]` 指向 path 依赖也绕不过这个检查
  （2026-12-20 实测）。发布前对这三个 crate 只能用
  `cargo package -p <crate> --list` 验证打包清单；
  **不能**声称它们已验证可发布。真正的完整验证是按顺序
  发布时、每个 crate 发布前跑的那次 dry-run（此时其依赖
  已在注册表中）。

2026-12-20 本地准备阶段的实测结果见本文末尾「实测记录」。

## 发布命令（经 Maicy 拍板后执行）

前置：Maicy 本人在 crates.io 用 GitHub 账号登录、验证邮箱，
创建 API token（权限至少含 publish-new；后续版本需要
publish-update），在自己机器上 `cargo login`。**token 不进
聊天、不进仓库、不进 CI 日志。** 后续版本可评估 crates.io
Trusted Publishing（OIDC，免长期 token），首次发布建议
本地手动执行。

```bash
# 1. 传输层（无内部依赖）
cargo publish -p wncl-transport --dry-run --locked
cargo publish -p wncl-transport --locked
# 等索引传播：cargo search wncl-transport 能看到该版本

# 2. 适配器
cargo publish -p wncl-adapters --dry-run --locked
cargo publish -p wncl-adapters --locked
# 等索引传播

# 3. 门面
cargo publish -p wncl-core --dry-run --locked
cargo publish -p wncl-core --locked
# 等索引传播

# 4. CLI
cargo publish -p wncl-cli --dry-run --locked
cargo publish -p wncl-cli --locked
```

任一步 dry-run 失败就停下来查清原因，不要跳过 dry-run
直接发，也不要用 `--no-verify` 真发布。

## 发布后核对

1. 四个 crate 的 crates.io 页面：README、license、repository、
   keywords/categories 显示正确。
2. docs.rs 构建：`wncl-transport`、`wncl-adapters`、
   `wncl-core` 三个库 crate 的文档页构建成功
   （`wncl-cli` 是二进制 crate，documentation 指向仓库
   README）。
3. 干净环境冒烟：`cargo install wncl-cli` 后跑
   `wncl --help` 与 `wncl check`；新建临时项目
   `cargo add wncl-core` 能编译示例代码。
4. GitHub Release 与 tag 与 crates.io 版本对齐
   （正文 Added / Changed / Fixed / Security 分节，
   见 docs/DEVELOPMENT.md）。
5. 若发布内容有误：只能 `cargo yank --version <版本> -p <crate>`
   撤回（已下载者不受影响，新解析不再选用），然后 bump
   patch 版本重发；crate 名与已发布版本号永远不能复用。

## 等 Maicy 拍板的事项

- [ ] 是否发布到 crates.io、何时发布（本文只做准备）。
- [ ] 发布版本号：沿用 0.1.0（与本地 tag 内容有打包元数据
      差异）还是 bump 新版本。
- [ ] 是否占用裸名 `wncl`（当前方案不发）。
- [ ] crates.io 账号与 token 由 Maicy 本人创建并保管；
      是否给 crate 添加共同 owner（防单账号丢失）。
- [ ] 后续版本是否改用 Trusted Publishing（OIDC）从 CI 发布。
- [ ] GitHub 仓库公开与 CI 全绿的时机（crates.io 页面
      链接依赖仓库可公开访问）。

## 实测记录

（2026-12-20，本地准备阶段，分支 `chore/crates-io-packaging`；
结果以当时命令输出为准，发布前须在定版提交上重跑。）

- crate 名占用：`wncl-transport` / `wncl-adapters` /
  `wncl-core` / `wncl-cli` / `wncl` 在 crates.io API 均
  返回 404（未被占用，未保留）。
- 打包清单与 dry-run 结果：见下表（随实测更新）。

| crate | `cargo package --list` | `cargo package --no-verify` | `cargo publish --dry-run` |
| --- | --- | --- | --- |
| wncl-transport | 通过，15 文件含 README/LICENSE，无警告 | 通过，180.6KiB（压缩 45.1KiB） | **通过**（打包 + verify 构建 + 模拟上传，exit 0） |
| wncl-adapters | 通过，15 文件含 README/LICENSE，无警告 | 失败（预期）：注册表无 `wncl-transport` | 失败（预期）：同左，打包阶段 |
| wncl-core | 通过，16 文件含 README/LICENSE/示例/测试，无警告 | 失败（预期）：注册表无 `wncl-adapters` | 失败（预期）：同左，打包阶段 |
| wncl-cli | 通过，9 文件含 README/LICENSE，无警告 | 失败（预期）：注册表无 `wncl-core` | 失败（预期）：同左，打包阶段 |

注：文件数含 cargo 自动生成的 `.cargo_vcs_info.json`、
`Cargo.lock`、`Cargo.toml`、`Cargo.toml.orig`。
