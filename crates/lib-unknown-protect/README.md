# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针（反调试、沙箱时钟漂移、虚拟化 / 模拟执行、进程内只读 hook / 完整性检测）以及运行时锁与单向熔断状态机（`protect-runtime-lock`，由 `protect` 聚合默认启用）。

令牌探针独立返回 `Option<u64>`（`detect::hook::unix::maps::init_baseline` / `reset_baseline` 等控制接口返回 `Option<()>`，`detect::hook::pattern` 纯逻辑函数不返回令牌）：

- `Some(token)`：`lib_unknown_opaque::verify(token)` 返回 `Ok((bool, (fold8, score)))`：
  - `bool == true` 表示检查通过、未发现风险；此时 `score` 不承诺语义。
  - `bool == false` 表示命中风险或核心输入被截断/缺失；`score`（即 `verify(token)?.1.1`，取值范围 `1..=255`）是该 `false` 判定为真实风险而非误报/环境失败的确定性评分。评分越高确定性越高，`1` 保留给核心输入不可读等 fail-closed 路径。
  - `Err(_)` 表示令牌损坏或被篡改。
- `None`：运行时无法判定（辅助模块缺失、CPU 特性不足、无法采样/无可用值等），**不要当作通过**。核心输入不可读、`/proc/self/maps` 截断等 fail-closed 失败路径返回 `Some(false, 1)` 风险令牌而非 `None`。平台/架构专属探针仅在受支持的当前 OS/架构上编译与导出，不提供总是返回 `None` 的桩函数。

crate 同时提供分层聚合入口：

- 根模块 `lib_unknown_protect::detect()`（等价于 `detect::run()`）：运行当前启用 feature 下的全部模块探针；
- 模块入口 `detect::dbg::detect()`、`detect::sandbox::detect()`、`detect::vm::detect()`、`detect::hook::detect()`：只运行对应模块探针。

聚合入口按固定层序 `L0 → L4` 执行（低开销、低可观测性优先：纯 CPU/指令/PEB → 轻量环境/查询 → 中等 API/枚举 → 重解析扫描 → 侵入/阻塞探针），层内顺序在运行期随机化。风险语义令牌（`false`）的评分会累加，累计达到 `230` 时立即返回风险令牌（`false`，分数 `255`）；高确定性探针的单项评分不低于 `230`，可单项触发风险；低/中置信度探针需组合累加触发。`None` 跳过且不计分；内部令牌校验失败或探针表超出单层容量时 fail-closed 返回 `255` 分风险令牌。全部层执行完仍未达到阈值时返回通过语义令牌（低字节为已累计风险分，取值 `0..=229`，仅诊断用途）；所有探针均为 `None` 时返回 `None`。

> 聚合入口包含 L4 探针（如 `ptrace_traceme`、`clock_drift`、`wmf::check` 与 Windows 全模块扫描），可能存在 fork/ptrace、同步休眠、COM/临时文件或较长耗时；`unexpected_libs` 仍需调用方预先初始化基线。显式别名 `maps_suspicious` 与参数化变体 `plt_got_with_policy` 不重复注册进调度表，其余模块探针（含 `unix::maps::anonymous_rwx`）均纳入聚合。

crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作。

## 快速开始

```toml
[dependencies]
lib-unknown-protect = "0.10" # 默认启用 `protect` 聚合（四类探针 + protect-runtime-lock）
lib-unknown-opaque = "0.10"  # 示例直接调用 lib_unknown_opaque::verify 校验令牌
```

```rust
# #[cfg(all(
#     feature = "protect-detect-dbg",
#     unix,
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         )
#     )
# ))]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::dbg;

// 独立探针示例：检查 LD_PRELOAD / FRIDA_SERVER / QEMU_SET_ENV 等注入环境变量。
if let Some(token) = dbg::env() {
    // 验证令牌并读取结果；`false` 表示命中风险。
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(all(
#     feature = "protect-detect-dbg",
#     unix,
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         )
#     )
# )))]
# fn main() {}
```

其它特性示例：

```rust
# #[cfg(all(
#     feature = "protect-detect-sandbox",
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         ),
#         all(
#             windows,
#             any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
#         )
#     )
# ))]
# fn main() {
use lib_unknown_protect::detect::sandbox;
let _ = sandbox::clock_drift();
# }
# #[cfg(not(all(
#     feature = "protect-detect-sandbox",
#     any(
#         all(
#             any(target_os = "linux", target_os = "android"),
#             any(
#                 target_arch = "x86_64",
#                 target_arch = "x86",
#                 target_arch = "aarch64",
#                 target_arch = "riscv64",
#                 target_arch = "loongarch64"
#             )
#         ),
#         all(
#             target_os = "macos",
#             any(target_arch = "x86_64", target_arch = "aarch64")
#         ),
#         all(
#             windows,
#             any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
#         )
#     )
# )))]
# fn main() {}
```

```rust
# #[cfg(all(feature = "protect-detect-vm", any(target_arch = "x86", target_arch = "x86_64")))]
# fn main() {
use lib_unknown_protect::detect::vm;
let _ = vm::hypervisor_signature();
# }
# #[cfg(not(all(feature = "protect-detect-vm", any(target_arch = "x86", target_arch = "x86_64"))))]
# fn main() {}
```

```rust
# #[cfg(all(
#     feature = "protect-detect-hook",
#     any(target_os = "linux", target_os = "android"),
#     any(
#         target_arch = "x86_64",
#         target_arch = "x86",
#         target_arch = "aarch64",
#         target_arch = "riscv64",
#         target_arch = "loongarch64"
#     )
# ))]
# fn main() {
use lib_unknown_protect::detect::hook;
let _ = hook::unix::maps::maps();
let _ = hook::unix::fd::fd();
# }
# #[cfg(not(all(
#     feature = "protect-detect-hook",
#     any(target_os = "linux", target_os = "android"),
#     any(
#         target_arch = "x86_64",
#         target_arch = "x86",
#         target_arch = "aarch64",
#         target_arch = "riscv64",
#         target_arch = "loongarch64"
#     )
# )))]
# fn main() {}
```

可运行示例报告已启用探针：

```bash
# detect::dbg / detect::sandbox / detect::vm / detect::hook 探针
# 性能计时请使用 --release；REPORT_THREADS=1 可跳过并发校验
# （ptrace_traceme 要求单线程启动阶段，并发列显示 n/a）
cargo run --release -p lib-unknown-protect --example report --all-features
```

## 探针概览

| 模块 | 特性 | 探针 |
|:-----|:-----|:-----|
| `detect::dbg` | `protect-detect-dbg` | Linux/Android 受支持架构：`tracer_pid`、`wchan`、`suspicious_dylibs`、`ptrace_traceme`、`env`；macOS x86_64/aarch64：`sysctl_ptrace`、`suspicious_dylibs`、`env`；Windows 受支持架构：`is_debugger_present`、`remote_debugger_present`、`debug_port`、`debug_object`、`debug_flags`、`peb_being_debugged`（`peb_nt_global_flag` 仅 x86_64/x86，`hardware_breakpoints` 仅 x86_64） |
| `detect::sandbox` | `protect-detect-sandbox` | `clock_drift`、`env_identity_mismatch`（Linux/Android/macOS/Windows 受支持架构） |
| `detect::vm` | `protect-detect-vm` | 按当前 OS/架构条件编译：x86/x86_64：`hypervisor_signature`、`hypervisor_leaf_consistent`、`cpuid_vbox_hypervisor`、`cpuid_virtual_brand`、`cpuid_identity_consistent`；x86_64：`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`；AArch64 小端 Linux/Android：`lse_signed_minmax`、`arm64_dt_hypervisor`；Linux/Android 受支持架构：`sysfs_hypervisor_type`；Linux/Android 或 Windows：`dmi_fingerprint`、`pci_virtual_device`；Linux/Android/macOS/Windows 受支持架构：`env_fingerprint`；Windows x86_64/x86/aarch64：`windows_scsi_vbox_device`、`windows_vbox_usb_device`、`windows_storage_vbox_ident`、`windows_acpi_hypervisor_vendor`、`windows_acpi_oem_fingerprint`、`windows_guest_additions_registry`、`windows_guest_additions_files`、`windows_mac_oui_virtualbox`、`windows_vbox_shared_folder`、`windows_vbox_ga_iso_label`、`wine_signature`、`wmf::check`；macOS：`hypervisor_present` |
| `detect::hook::pattern` | `protect-detect-hook` | `classify_patch` 等平台无关纯逻辑函数（不返回令牌；跳转链/trampoline 校验为内部实现） |
| `detect::hook::unix` | `protect-detect-hook` | 仅 Linux/Android 受支持架构：`maps::maps`、`maps::maps_suspicious`、`maps::anonymous_rwx`、`maps::unexpected_libs`、`maps::init_baseline`、`maps::reset_baseline`、`fd::fd` |
| `detect::hook::linux` | `protect-detect-hook` | 仅 Linux/Android 受支持架构：`integrity::{prologue_self, prologue_libs, text_integrity}`、`smaps::page_private`、`got::got` |
| `detect::hook::android` | `protect-detect-hook` | 仅 Linux/Android 受支持架构：`named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy` |
| `detect::hook::macos` | `protect-detect-hook` | 仅 macOS x86_64/aarch64：`text_permissions`、`dyld_images`、`csops_status` |
| `detect::hook::windows` | `protect-detect-hook` | 仅 Windows x86_64/x86/aarch64：`exports::{ntdll_stubs, export_prologue, dbg_api_integrity}`、`tables::{eat, iat}`、`memory::{private_exec_pages, text_integrity}` |


## 运行时锁与单向熔断（`"protect-runtime-lock"`，由 `protect` 聚合启用）

`runtime_lock` 模块在 `protect-runtime-lock` 特性下提供两层接口（依赖 `lib-unknown-crypto/crypto-core`、`lib-unknown-lock` 与 `lib-unknown-opaque`；目标须支持 `target_has_atomic = "64"`，否则编译期报错）：

1. **纯锁状态机 `RuntimeLock`**：只包含双帧不透明令牌锁与单向熔断逻辑，不包含探针采集、崩溃处置或任务调度：

| 接口 | 说明 |
|:-----|:-----|
| `RuntimeLock::new(seed)` | 构造 `Unprimed` 状态的实例（种子会被规范化为奇数，且不是安全参数） |
| `advance(new_token)` / `advance_verify(new_token)` | 归档当前帧到 `rec`、步进计数器并聚合探针令牌；`advance` 返回可交给 `verify` 校验的不透明结果令牌，`advance_verify` 直接返回校验后的布尔结果；`Fused` 为无副作用终态，直接返回合法假令牌且不改写帧 |
| `peek()` | 状态查询：`Unprimed` / `Active` / `Fused` / `Tampered` / `Contended` / `Poisoned`；仅 `Contended` 可经 `LockState::is_retryable()` 判定为可稍后重试的瞬态竞争，其余非 `Active` 状态均 fail-closed。检测到结构篡改或锚点回滚时永久进入 `Poisoned`（首次查询返回 `Tampered`）；放行门禁请显式判断 `peek() == LockState::Active` |
| `try_is_primed()` | 精确查询是否已完成首次推进：`Ok(true)` 表示 `Active` / `Fused`，`Ok(false)` 表示 `Unprimed`，`Err(state)` 原样暴露 `Contended` / `Tampered` / `Poisoned` |
| `checkpoint()` / `check_anchor(anchor)` / `Anchor` | 在可信位置保存当前步数与帧 hash 的带外锚点；`check_anchor` 发现当前状态早于锚点（回滚）或同一步数 hash 不同（分叉）时永久熔断并返回 `Tampered` |

2. **全局检测门禁**（同时启用 `protect-runtime-lock` 与任一 `protect-*` 探针特性时可用；以下接口均为 `RuntimeLock` 的 `&self` 方法，可经全局 `RUNTIME_LOCK` 调用）：

| 接口 | 说明 |
|:-----|:-----|
| `RUNTIME_LOCK` | 全局 `lib_unknown_lock::LazyLock<RuntimeLock>`：首次访问时创建锁并运行一次 `detect()` 完成首次推进；命中风险或 `detect()` 返回 `None` 时按 fail-closed 注入假令牌进入 `Fused` |
| `RUNTIME_LOCK.advance_detect() -> bool` | 运行聚合检测 `detect()` 并推进锁，返回是否仍处于放行状态；`detect()` 返回 `None` 时按 fail-closed 注入假令牌进入 `Fused` 并返回 `false` |
| `RUNTIME_LOCK.fast_check() -> bool` | 廉价门禁查询（不重新运行探针）：仅 `Active` 返回 `true`，`Unprimed` / `Contended` / `Fused` / `Tampered` / `Poisoned` 均返回 `false`（fail-closed） |
| `RUNTIME_LOCK.periodic_detect(cycle) -> bool` | 周期调度：以均值为 `cycle` 次调用的随机间隔执行一次 `advance_detect()`，其余调用执行 `fast_check()`；`cycle <= 1` 时每次调用都完整检测，首次调用必定完整检测，相邻完整检测间隔上限为 `2 * cycle - 1` 次调用。同一把锁上的调度状态由所有调用点共享：不同 `cycle` 混用时，任一调用点在自身至多 `2 * cycle - 1` 次调用内会观测到一次完整检测，全局平均间隔偏向较小的 `cycle`。聚合检测可能包含阻塞或侵入性的 L4 探针，请按调用时机评估耗时 |
| `RUNTIME_LOCK.periodic_detect_with(cycle, input, tf, ff) -> Result<RT, RF>` | 按同一周期调度分发显式回调：通过时调用 `tf(input)` 返回 `Ok`，未通过时调用 `ff(input)` 返回 `Err` |
| `RUNTIME_LOCK.periodic_detect_with_crash(cycle, input, tf) -> R` | 按同一周期调度；通过时调用 `tf(input)` 并返回，未通过时进入内部崩溃路径（不返回），用于以进程终止作为拒绝策略的场景 |

> 请使用上述 `RUNTIME_LOCK.periodic_detect*` 系列接口（或 `RUNTIME_LOCK.advance_detect()` / `RUNTIME_LOCK.fast_check()`）驱动全局门禁；也可在自建 `RuntimeLock` 实例上调用同名方法。

- 生命周期 `Unprimed → Active → Fused` 写入 `cur` / `rec` 双帧，`prev_hash` 链接相邻帧并参与结构校验（同时校验 phase 与令牌布尔值一致性）：初始 `Unprimed` 默认 fail-closed；**首次 `advance` 无论真假都会离开 `Unprimed`**，为真进入 `Active`，为假或被篡改直接 `Fused`；`Active` 后当前令牌纳入每次聚合，任一探针为假或被篡改即熔断。
- 写者由自旋互斥标志串行化，发布阶段以单个 `seq` 保护双帧（`cur` / `rec`）；`SeqWrite` 异常 Drop 或写者 unwind 时先置 `Poisoned` 再恢复偶数 `seq`，避免奇数 `seq` 卡死。`no_std` 下写者锁为自旋锁；持有者被抢占时其他推进/读取调用会忙等。
- 读路径不调用 `mask`、不触碰全局 nonce、不执行不透明谓词；读取失败且存在合法写者时返回 `Contended`（可重试），无写者却无法取得稳定视图或结构校验失败视为损坏并永久 `Poisoned`。
- `new_token` 与内部令牌必须来自同一编译实例的 `lib-unknown-opaque`（同 `SEED`）；混用不同版本 crate 或不同 `SEED` 的旧版重导出会导致令牌校验失败，`advance_verify` 返回 `false` 且锁进入 `Fused`（不会恢复为 `Active`）。令牌协议不校验 nonce 新鲜度，旧真令牌重放可被接受，调用方须自行保证探针令牌新鲜且不暴露给不可信输入。

```rust
# #[cfg(feature = "protect-runtime-lock")]
# fn main() {
use lib_unknown_opaque::{opaque_false_fast, opaque_true_fast};
use lib_unknown_protect::runtime_lock::{LockState, RuntimeLock};

let lock = RuntimeLock::new(0x1234_5678_9ABC_DEF0);
assert_eq!(lock.peek(), LockState::Unprimed);
assert_eq!(lock.try_is_primed(), Ok(false));
assert!(lock.advance_verify(opaque_true_fast!()));
assert_eq!(lock.peek(), LockState::Active);
assert_eq!(lock.try_is_primed(), Ok(true));
let anchor = lock.checkpoint().unwrap();
assert_eq!(lock.check_anchor(anchor), LockState::Active);
assert!(!lock.advance_verify(opaque_false_fast!()));
assert_eq!(lock.peek(), LockState::Fused);
assert_eq!(lock.try_is_primed(), Ok(true));
# }
# #[cfg(not(feature = "protect-runtime-lock"))]
# fn main() {}
```

## 特性标志

| Feature | 默认 | 说明 |
|:--------|:----:|:-----|
| `default` | ✅ | 等于 `["protect"]` |
| `protect` | ✅ | 等于 `["protect-detect-dbg","protect-detect-sandbox","protect-detect-vm","protect-detect-hook","protect-runtime-lock"]`（全部探针特性 + 运行时锁） |
| `protect-detect-dbg` | ✅ | 反调试探针 |
| `protect-detect-sandbox` | ✅ | 沙箱探针：时钟漂移、用户名/主机名不一致检测 |
| `protect-detect-vm` | ✅ | 虚拟化 / 模拟执行探针与 Windows WMF 硬件编码器探针 |
| `protect-detect-hook` | ✅ | 运行时 hook / 完整性探针 |
| `protect-runtime-lock` | ✅ | 运行时锁与单向熔断状态机（依赖 `lib-unknown-crypto/crypto-core`、`lib-unknown-lock` 与 `lib-unknown-opaque`；要求目标支持 `target_has_atomic = "64"`）；同时启用任一探针特性时额外提供全局门禁 `RUNTIME_LOCK` 与 `advance_detect` / `fast_check` / `periodic_detect*` 调度接口 |
| `alloc` | ✅ | 堆分配支持，各探针特性会自动启用 |


## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作。
- **平台与架构**：探针仅在受支持的当前 OS/架构上编译与导出（见上表），不支持的目标不提供桩函数。

## 测试分层与人工验证

本 crate 的自动化测试按可信度分为以下层级：

- **纯逻辑/解析器单元测试**：覆盖边界、畸形输入与状态机规则；使用的字节/字符串夹具均为手写合成样本（见 `tests/fixtures/README.md`），不代表真实二进制、固件或系统状态。
- **令牌契约冒烟测试**：多数以 `smoke_` 前缀命名，仅验证探针可调用、不 panic 且返回令牌可通过 `lib_unknown_opaque::verify`；`if let Some` / `flatten` 形式允许 `None`，不验证检测结论。少数合成环境测试（如 `detect::vm::devices::linux`、`detect::vm::firmware::sysfs_hypervisor`、`detect::vm::insn_bt` 中的 `synthetic_*` / `probe_path_*`）直接构造输入并断言 `verify(...).0` 检测结论，不使用 `smoke_` 前缀。
- **单边 host smoke 测试**：仅在当前运行主机上断言“干净时通过/可判定”，用于防误报回归，不代表检出能力验证。
- **复杂环境/原生指令测试**：部分带 `#[ignore]`，需人工在对应平台执行：
  ```bash
  cargo test -p lib-unknown-protect --all-features -- --ignored
  ```

真实环境判定由 `examples/report.rs` 人工在不同环境中运行并对比验证（当前阶段暂不构造复杂注入/真实样本自动化测试）：

```bash
# 默认表格模式
REPORT_THREADS=1 nopause=1 \
  cargo run --release -p lib-unknown-protect --example report --all-features

# 稳定 TSV 模式（无耗时噪声，便于保存与跨环境 diff；schema=2 含 score 列）
REPORT_THREADS=1 REPORT_ROUNDS=1 REPORT_FORMAT=tsv REPORT_LABEL=linux-bare nopause=1 \
  cargo run --release -p lib-unknown-protect --example report --all-features \
  > report-linux-bare.tsv
```

可选环境变量：`REPORT_LABEL`（环境标签，如 `win11-native`、`vbox-win10`、`android-emulator`）、`REPORT_FILTER`（按探针名子串过滤）、`REPORT_THREADS` / `REPORT_ROUNDS`（并发一致性检查配置；设为 `REPORT_THREADS=1` 可跳过多线程校验）。

人工对比建议覆盖：干净原生 Linux/Windows/macOS、VirtualBox/VMware/QEMU/KVM/Hyper-V 等虚拟机、Wine、被调试器附加的进程，以及 Android 设备/模拟器；重点确认预期命中的探针在风险环境中返回 `risk`、干净环境返回 `pass`，并记录 `none` 项的环境原因（`none` 表示无法判定，不得当作通过）。后续版本再补充真实样本语料与复杂环境构造的自动化验证。

## 安全性

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。所有 `unsafe` 块均附带 `// SAFETY:` 注释；探针结果是由 `lib-unknown-opaque` 生成的不透明谓词令牌（非密码学 MAC，不抵抗可主动读写进程内存的攻击者），校验失败时应按 fail-closed 处理。

- `RuntimeLock` 的结构 hash（含 `prev_hash` 相邻帧衔接）与令牌校验**不是密码学 MAC**：`seed` 可由 `c2 - c1` 推导，`mask` / `verify` 公开且令牌可重放（旧真令牌可再次通过 `advance`）；`phase` 虽受 hash 约束，但**同时恢复整对历史 `(cur, rec)` 快照仍可绕过结构校验**，只有调用方使用 `checkpoint()` 在不可信内存之外保存锚点并调用 `check_anchor()` 才能检测此类回滚/分叉；`RuntimeLock` 不能抵抗能主动读写进程内存的攻击者，仅用于提升逆向/静态分析成本、检测意外损坏与非一致性写入，以及在诚实内存且正常 API 顺序前提下实现单向熔断。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
