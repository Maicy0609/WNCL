# 开发流程与提交规范

> 生效基线：`baseline-2026-12-19`，指向本仓库的 bootstrap 提交
> （2026-12-19 的 `master` 初始 tip）。
> 本文件随 bootstrap 提交进入仓库；此前的讨论与设计不在本流程
> 约束内，历史不做重写。
> 本规范继承自 fanqie 项目 `docs/DEVELOPMENT.md`，按 WNCL 的
> 实际情况适配；fanqie 专属的上游冻结与 blob 一致性约束不迁移，
> 其等价物见「本仓库的额外约束」。

## 铁律

**① 未经允许，禁止向 `master` 分支合并或提交。**

`master` 只接受"经批准后的合并"。任何情况下都不允许直接
`git commit` / `git push` 到 `master`，包括"只是改一行文档"。

唯一例外是仓库 bootstrap：新仓库没有 `master` 可切分支，
初始提交（项目章程、本文档、工具链钉版、workspace 骨架）
直接建立 `master` 并打基线 tag。此后一切变更走标准流程，
例外不延续。

合并批准通过审批卡触发维护者手机推送，不只在聊天里口头问。

## 标准流程

### 1. 新建分支，按标准命名

| 类型 | 命名 | 例 |
|---|---|---|
| 新功能 | `feat/<描述>` | `feat/newfeature` |
| 缺陷修复 | `fix/<描述>` | `fix/ui-bug` |
| 文档 | `docs/<描述>` | `docs/operations-runbook` |
| 构建/CI/工具链 | `chore/<描述>` | `chore/toolchain-pin` |
| 重构 | `refactor/<描述>` | `refactor/tech-debt` |
| 发布 | `release/<版本>` | `release/v0.1.0` |

从 `master` 当前 tip 切出，不要从旧分支或 tag 切。

发布走 release 分支：版本 bump、CHANGELOG 归档、源码包在
release 分支准备，审批卡合并 `master` 后再建 GitHub Release，
正文用 Added / Changed / Fixed / Security 分节
（无内容的小节省略）。

### 2. 在分支上完成开发

- 一次只做一件事；发现别的问题就另开分支，不要顺手塞进来
- 不要改与本次目的无关的文件（格式化、顺手重命名都算）
- 借用/引用外部代码必须注明来源；CC 子许可证带 NC（非商业）
  标注的代码禁止直接使用，必须重写实现，不用其源代码

### 3. 通过全部检查才提交

**门禁（全部必须通过）：**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

涉及真二进制、网络外壳、部署或发布时再加 e2e：真跑
`wncl check` / `wncl request` 并核对输出；涉及
Dockerfile/compose 时再跑容器构建与 smoke。CI 固定包含
e2e 与 image job（仓库上 GitHub 后），本地纯文档修正可
说明未跑这两项的原因。

真实网络探测须限速、只读优先；发送任何与真实账号关联的
数据包前必须做合规性校验：参数与官方客户端正常请求一致、
数值合法有界。真实写测试要 log 详细到能看失败/异常/成功
并给出断言，测完恢复原样并给出测试报告。

**代码风格检查**：除 `clippy -D warnings` 外，提交前自查一遍 diff ——
注释是否解释了"为什么"而不是"是什么"、是否有遗留的调试输出、
新增配置项是否进了 `--help` 与环境变量清单。

**Agent 交叉检查**：提交前由另一个 Agent 复核本次 diff。
交叉检查要给出具体结论（哪一行、什么问题），不是"看起来没问题"。
交叉检查提出的问题必须处理或明确说明为什么不处理。

### 4. 清理提交

合并多余、不必单独存在的提交，保持时间线干净：

- **纯修补**（补上一个提交漏掉的东西，如 `--help` 文本）应并入它修补的那个提交
- **对上一个提交的事实更正**应并入被更正的提交，不让错误结论留在历史里
- 同一份文档的增量步骤可以合并
- **发布提交、带 tag 的提交、按批次登记的提交不要合并** ——
  它们各自对应外部可引用的锚点

清理后必须验证：`git diff <清理前 tip> <清理后 tip>` 为空
（合并提交只改历史，不改任何文件内容）。

**历史重写需要维护者单独批准**，不属于日常流程。

### 5. 经批准后合并 `master`

- 由维护者明确批准后才合并（审批卡）
- 合并后 `master` 的 tip 必须能通过全部门禁
- 需要覆盖 `master`（重写历史）时，用 `--force-with-lease`，并提前说明影响

### 6. 清理分支与多余 tag

- 合并后删除已合并的分支（本地与远端）
- 删除临时保底 tag（如 `pre-cleanup-*`），确认无误后再删
- 不要留指向孤儿提交的 tag
- 发布 tag（`v0.1.0` / `v0.2.0`）与基线 tag（`baseline-*`）保留

## 本仓库的额外约束

- **能力边界表是唯一权威**：README 的能力边界表登记 WNCL
  能替代什么、不等价什么、不支持什么；改了行为却没同步
  该表的提交视为未完成。诊断中的 `BLOCKED` 是环境策略
  结果，不得误报成软件故障。
- **凭据不落盘、不入日志**：代理密码与 API Token 只从环境
  变量或系统凭据存储读取；示例配置、日志、诊断报告一律
  脱敏（URL 凭据、Authorization 头、敏感查询参数）。
- **统一客户端**：Adapter 不得各自创建 HTTP Client 或各自
  读取代理配置；公开 API 不泄漏底层传输库的类型
  （如不返回 `reqwest::Response`）。
- **工具链钉在 1.100.1**，各处必须同步：`rust-toolchain.toml`、
  CI 的 `toolchain:` 输入（仓库上 GitHub 后）、Dockerfile 的
  `FROM`（有容器时）。
- **测试重点是 Rust**：门禁以 cargo 三件套为准，不引入
  Python 测试面。
