# Semver 与稳定性政策

- 四个 crate（`wncl-core` / `wncl-transport` / `wncl-adapters` /
  `wncl-cli`）同版本号发布，workspace 统一 `version`。
- 1.0 之前：minor 升级可含破坏性变更，patch 只做修复；
  破坏性变更必须写入 CHANGELOG 的 Changed 分节并给出迁移说明。
- 公开 API 以 `wncl-core` 门面重导出为准；`#[doc(hidden)]`
  项（如原始代理 URL 访问器）不属于稳定 API，随时可变，
  下游不要依赖。
- MSRV：`rust-version = 1.88`（let-chains 需要）。抬 MSRV 视为
  minor 变更并记入 CHANGELOG。
- 能力边界表（README）是行为契约：边界变化与代码变更同
  一分支落地。
