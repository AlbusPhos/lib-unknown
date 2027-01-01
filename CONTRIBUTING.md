# 贡献与开发规范 (Contributing & Development Standards)

感谢对 `lib-unknown` 的关注与贡献！本文件定义整个 Workspace 的代码规范、文档模板、安全边界与提交流程。

---

## 1. 核心架构与依赖红线

1. **`no_std` 优先与零默认第三方依赖**：
   - 除 `lib-unknown-polymorphism`（过程宏 crate，仅在编译期依赖 `proc-macro2` / `quote` / `syn`）、仅开发期使用且依赖 `std` 的 `lib-unknown-compiletest` 及 WASM 目标熵源（`lib-unknown-seed` 按 target 条件引入 `wasm-bindgen` / `wasi`）外，运行时 crate 默认保持 **`#![no_std]`、零 `crates.io` 依赖、不链接 `libc`**。
   - 堆分配能力必须通过显式的 `alloc` feature 隔离，标准库能力通过 `std` feature 隔离（`std` 传递启用 `alloc`）。
2. **Workspace 分层原则**：
   - 新功能先放入对应职责的独立子 crate，再由门面 crate [`lib-unknown`](crates/lib-unknown) 按细粒度 feature 重导出；
   - 新增或变更公开 feature 时，需同时核对子 crate、`lib-unknown` 门面、根 `README.md` 与对应子 crate `README.md`。
3. **编译期多态与可复现约束（收窄后的最小要求）**：
   - **`#[poly]` 适用范围**：仅要求承担安全/混淆/对抗职责或位于导出边界的非测试生产函数标注 `#[poly]`（同一函数最多标注一次），并优先引入[lib-unknown-polymorphism](crates/lib-unknown-polymorphism)。`#[test]` 函数不标注 `#[poly]`。
   - **豁免**：以下函数与 `#[poly]` 的随机 `#[inline]`/`#[cold]` 语义冲突或属于确定性边界，明确豁免：trait 声明；`#[naked]`；`#[no_mangle]` / `#[export_name]` 导出入口；`#[panic_handler]` / `#[global_allocator]` / `#[alloc_error_handler]`；固定 ABI 的 `extern "C"` 导出；已显式指定 `#[inline(always)]`/`#[inline(never)]` 且需要固定的函数；过程宏入口（`lib-unknown-polymorphism` 自身）；纯重导出、机械转发、极简访问器与测试辅助函数。豁免项可在 PR 说明或代码旁以 `// poly-exempt: <原因>` 标注。
   - **`poly_track_env!()`**：仅当 crate 自身源码使用依赖编译期种子的宏（`#[poly]`、`#[poly_attr]`、`poly_branch!`、`const_random!` 等）时，才必须在 crate 根调用一次 `lib_unknown_polymorphism::poly_track_env!()`，保证 `POLY_SEED` 变化触发 Cargo 重编译；仅在调用点展开的宏定义或纯重导出 crate 可豁免。
   - 仓库不提供 `reproducible` Cargo feature；可复现构建仅通过设置 `POLY_SEED` 环境变量实现，新增 crate 也不得为可复现性添加 Cargo feature。
   - 所有 `.rs` 源文件（含示例与测试）须在文件头包含 `// SPDX-License-Identifier: MPL-2.0`；CI 会执行专项检查。
4. **开发依赖与发布顺序**：
   - 测试、示例或基准测试需要使用工作区内的随机数或编译测试工具时，在该 crate 的 `[dev-dependencies]` 中使用相对路径，按需选择特性；不要使用 `workspace = true` 继承带版本号的依赖，也不要为仅本地使用的开发依赖填写 `version`。
     ```toml
     [dev-dependencies]
     lib-unknown-rand = { path = "../lib-unknown-rand", default-features = false, features = ["rand-default"] }
     lib-unknown-compiletest = { path = "../lib-unknown-compiletest" }
     ```
   - 上例按实际需要选择，不必同时添加两个依赖。仅指定 `path`、未指定 `version` 的开发依赖不会列入发布包的规范化清单，可避免将仅测试使用的工作区依赖引入发布依赖顺序；发布包内若保留依赖这些工具的测试或示例，其独立运行需要另行提供依赖。

---

## 2. Cargo Feature 命名与层级规范

为避免 Cargo 依赖图发生非预期的 Feature 合并污染，所有子 crate 与门面 crate `lib-unknown` 必须严格遵守以下特性设计规范：

### 2.1 基础通用特性（Base Features）

每个子 crate 根据自身职责，在 `Cargo.toml` 中按需提供以下基础特性：

1. **`default`（必需）**：
   - 所有子 crate 必须显式声明 `default = [...]`（即使为空数组 `default = []`，也不得省略）。
   - 子 crate 的 `default` 应包含其核心聚合特性（见 2.2 节）。
2. **`alloc` 与 `std`（按需提供）**：
   - 涉及堆分配接口的 crate 必须提供 `alloc = ["dep?/alloc", ...]`，将堆支持传递给已启用的依赖，不得单独激活可选子功能。
   - 涉及标准库能力的 crate 必须提供 `std = ["alloc", "dep?/std", ...]`（若该 crate 支持 `alloc`，`std` 必须显式包含 `"alloc"`）。

### 2.2 子 crate 功能划分与命名规范

设子 crate 名称为 `lib-unknown-<name>`（去掉 `lib-unknown-` 前缀后的短名为 `<name>`）。所有子 crate 与门面 `lib-unknown` 必须遵循同一套命名规则，不设历史例外或兼容别名：

1. **功能较丰富、可正交拆分的子 crate**（如 `types`、`crypto`、`rand`、`encoding`、`hash`、`sys`、`binfmt`、`protect`）：
   - **子功能命名**：统一采用 **`<name>-<subfeature>`** 格式（全小写连字符命名，如 `types-buffer`、`crypto-chacha20`、`sys-io`、`sys-heap`、`protect-detect-vm`）。不得保留无前缀名称、历史遗留名称或兼容别名。
   - **聚合特性**：必须定义与短名同名的聚合特性 **`<name>`**，汇总该 crate 的核心常规子功能特性。
   - **门面转发**：门面 `lib-unknown` 必须为子 crate 的每个公开子功能提供**同名**转发特性（`<name>-<subfeature>` → `lib-unknown-<name>/<name>-<subfeature>`），并保持同名特性语义一致；聚合特性同样按同名转发或由同名子特性聚合得到。
   - **默认启用**：子 crate 的 `default` 必须包含 `<name>`，可额外显式列出默认启用的独立层次特性（如 `lib-unknown-sys` 的 `sys-io` / `sys-fs`）；默认集合须在根 README 与子 crate README 中同步说明。
   - **同步要求**：新增或重命名公开 Feature 时，必须同步修改子 crate、门面、根 `README.md`、对应子 crate `README.md`、CI Feature 组合与 `CHANGELOG.md`。
   ```toml
   # 示例：crates/lib-unknown-encoding/Cargo.toml
   [features]
   default = ["encoding"]
   encoding = ["encoding-hex", "encoding-base64", "encoding-e2612181"]
   encoding-hex = []
   encoding-base64 = []
   encoding-e2612181 = ["lib-unknown-crypto/crypto-core"]
   alloc = []
   ```
### 2.3 独立 Flag 与特殊行为特性

对于不属于常规功能模块划分的独立特性，必须按其行为语义进行命名与隔离，**默认关闭，不得纳入 `<name>` 聚合特性**：

> 统一格式： `<name>-<subfeature(可选)>-<flag(可含-)>`

1. **硬件/架构扩展与平台开关**：
   - **适用场景**：依赖特定 CPU 指令集扩展、特定 OS 内核版本行为、或改变底层策略（如缓存容量、自动加载、禁用运行时回退、直接读取架构特权寄存器）的特性；
   - **隔离原则**：
      - 必须保持 **Opt-in（默认关闭）**，不得被 `<name>` 聚合特性包含；若文档明确将其定义为默认行为，只能在 `default` 中显式列出并在 README 说明；
      - 在 `Cargo.toml` 中必须显式声明其前置功能依赖（如 `sys-win-evasion-fsgsbase = ["sys-win", "lib-unknown-sys/sys-win-evasion-fsgsbase"]`），确保单独开启该 Flag 时也能正常编译；
      - 门面转发特性与子 crate 特性必须同名，不得再引入额外的门面别名。

2. **算法/后端实现切换（Backend & Strategy Flags）**：
   - **适用场景**：同一抽象接口下的底层实现替换。

### 2.4 非标准自研实现的时间代号与稳定性约定

对于**不承诺跨版本稳定**的非标准自研实现（包括模块、类型、算法函数、编码格式、Feature 名称及由该实现派生的公开符号），必须使用**开发日期编号**标识，格式为：

> `年年月月日日X`：年、月、日各两位数字，尾序号 `X` 为一位数字，共 7 位

- `X` **仅用于区分同一天开发的同一类算法**，取值为 `1`–`9`，不得扩展为多位序号。
- 示例：`2612181` 表示 `26` 年 `12` 月 `18` 日开发的该类第 `1` 个实现；同日同类第 `2` 个实现使用 `2612182`。
- 命名形式为在实现名后附加时间代号，例如 `Hasher2612181`、`AAC2612181`、`AAC2612182`、`mix2612183`、`E2612181`；对应的模块、函数与 Feature 名称保持同一代号（如 `aac2612181` / `crypto-aac2612181`、`e2612181` / `encoding-e2612181`）。
- 标准协议与规范实现（如 ChaCha20、RFC 4648 base64、hex 等）不使用开发日期编号。
- 这类实现**不承诺跨版本稳定**：其输出结果、数据格式、密文/令牌兼容性及公开 API 可能随版本调整；需要长期持久化或跨版本通信的场景应显式固定版本，或在版本升级时通过适配层完成转换。

## 3. `unsafe` 与内存安全规范

本项目通过 `[workspace.lints]` 强制执行以下规则：

1. **每个 `unsafe { ... }` 块必须附带 `// SAFETY:` 行内注释**（`clippy::undocumented_unsafe_blocks = "deny"`）：
   - 注释必须写在 `unsafe` 块之前（若 `unsafe { ... }` 位于宏调用参数中，请使用 `{ // SAFETY: ... \n unsafe { ... } }` 包裹）；
   - 说明当前上下文为何满足指针有效性、对齐、无别名、生命周期或寄存器破坏约束。
2. **每个公开 `unsafe fn` / `unsafe trait` 必须编写 `# Safety` 文档节**（`clippy::missing_safety_doc = "deny"`）：
   - 明确列出调用方或实现方必须履行的前置契约。

---

## 4. Rustdoc 与 `docs.rs` 规范（MSRV 1.92+）

1. **公开 API 完整性**：
   - 所有公开模块、结构体、枚举、字段、Trait、函数与宏均需有准确文档（`missing_docs`）。
   - 禁止同义反复式注释（如 `/// foo: foo`、`//// foo (foo)`）。
   - 返回 `Result` 的公开函数必须包含 `# Errors` 节（`clippy::missing_errors_doc`）。
   - 可能发生 `panic!` 或内部存在 `unwrap`/`expect` 的公开函数必须包含 `# Panics` 节（`clippy::missing_panics_doc`）。
   - 标记 `#[non_exhaustive]` 的类型需在文档中提示不要依赖穷尽匹配。
2. **Rustdoc 标准模板**：

```rust
/// 一句话摘要：动词开头，简述核心功能。
///
/// 可选：1～2 句边界行为或算法语义说明。
///
/// # Feature flags
///
/// 需要启用 `"<feature>"` 特性时说明其语义（不重复 `docs.rs` 自动生成的横幅）。
///
/// # Examples
///
/// ```rust
/// // 最小可运行示例；跨平台示例使用真实 `#[cfg(...)]` 或 `no_run` 注明原因。
/// ```
///
/// # Errors
///
/// - 当满足特定错误条件时返回对应的 `ErrType`。
///
/// # Panics
///
/// - 说明触发 panic 的输入或状态前提。
///
/// # Safety
///
/// 仅 `unsafe fn` / `unsafe trait` 填写：逐条列出调用方必须保证的前置条件。
```

3. **Rust 1.92+ `doc_cfg` 规范**：
   - 各 crate `src/lib.rs` 顶部统一声明 `#![cfg_attr(docsrs, feature(doc_cfg))]`，并在 `Cargo.toml` 中配置：
     ```toml
     [package.metadata.docs.rs]
     all-features = true
     rustdoc-args = ["--cfg", "docsrs"]
     ```
   - 默认依赖 1.92 的 `auto_cfg` 从真实 `#[cfg(...)]` 自动生成特性横幅；**禁止**使用 1.92 已移除的 `doc_auto_cfg` 与 `doc_cfg_hide`。
   - 仅在无真实 `#[cfg(...)]`（如 docs.rs 占位模块）或重导出自身条件不同时，手动使用 `#[cfg_attr(docsrs, doc(cfg(...)))]`；噪声平台条件可使用 `#[cfg_attr(docsrs, doc(auto_cfg(hide(...))))]`。

---

## 5. 双层 README 规范（唯一事实源）

1. **根 `README.md`（与 `crates/lib-unknown/README.md`）**：
   - 描述整个 `lib-unknown` 项目的设计哲学、Workspace 架构与子 crate 索引、门面 `lib-unknown` 的用法、全量 Feature 矩阵、平台支持矩阵与威胁模型。
2. **各子 crate 独立 `README.md`**：
   - 每个子 crate（`crates/<crate>/README.md`）专注于描述**该 crate 自身的定位、最小用法、核心 API 列表、特性开关与安全/平台约束**；
   - 对应 `Cargo.toml` 必须声明 `readme = "README.md"` 与 `documentation = "https://docs.rs/<crate>"`；
   - 对应 `src/lib.rs` 顶部必须通过 `#![doc = include_str!("../README.md")]`（相对 `src/lib.rs` 的路径）直接将 README 作为 crate 级文档，**不在 `src/lib.rs` 再维护重复的 `//!` 大段说明**；
   - 根 README 和子 crate README 中的 Rust doctest 示例必须显式编写 `fn main()`，以便 IDE 解析；特性或平台限定的示例应使用真实的 `#[cfg(...)]`，并为不满足条件的情况提供空的 `fn main()`。
   - 各 crate 的 `src/lib.rs` 应声明 `#![allow(clippy::needless_doctest_main)]`，保留 README 中显式的入口函数。
   - README 中的 Rust 代码块会作为 doctest 检查，必须可编译；`no_run` 仅编译而不运行，`ignore` 会跳过，使用时须注明原因。
   - README 中带 doctest 属性的 Rust 代码块在语言标识符后加空格，例如 ` ```rust ,no_run `；源码中的文档注释沿用原有写法。

---

## 6. 提交前本地检查清单

提交 PR 或发布前，请在仓库根目录依次通过以下验证：

```bash
# 1. 代码格式
cargo fmt --all -- --check

# 2. MSRV (1.92) 编译与严格 Clippy 检查
cargo +1.92 clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo +1.92 clippy --workspace --lib --all-features --locked -- \
  -D warnings \
  -D missing-docs \
  -D clippy::missing-errors-doc \
  -D clippy::missing-panics-doc \
  -D clippy::missing-safety-doc \
  -D clippy::undocumented-unsafe-blocks

# 3. 测试与 Doctest（含默认特性、无默认特性、全特性）
cargo test --workspace --all-features --locked
cargo test --workspace --doc --all-features --locked
cargo test -p lib-unknown --no-default-features --locked

# 4. 文档链接与 docs.rs 模拟构建
RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" \
  cargo doc --workspace --no-deps --all-features --locked
RUSTDOCFLAGS="--cfg docsrs -D warnings" \
  cargo +nightly doc --workspace --no-deps --all-features --locked

# 5. 打包干跑（验证各子 crate 的 README / LICENSE / 元数据完整性）
cargo publish --workspace --dry-run --locked
```

改动涉及公开 API、特性标志或破坏性变更时，请同步更新受影响的 `README.md` 与 `CHANGELOG.md`（遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)）。
