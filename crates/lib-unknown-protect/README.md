# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)]()
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试、沙箱时钟漂移、虚拟化 / 模拟执行，以及进程内只读 hook / 完整性检测。

所有探针独立返回 `Option<u64>`：

- `Some(token)`：`lib_unknown_opaque::verify(token)` 返回 `Ok((bool, (fold8, score)))`：
  - `bool == true` 表示检查通过、未发现风险；此时 `score` 不承诺语义。
  - `bool == false` 表示命中风险或核心输入被截断/缺失；`score`（即 `verify(token)?.1.1`，取值范围 `1..=255`）是该 `false` 判定为真实风险而非误报/环境失败的确定性评分。评分越高确定性越高，`1` 保留给核心输入不可读等 fail-closed 路径。
  - `Err(_)` 表示令牌损坏或被篡改。
- `None`：运行时无法判定（辅助模块缺失、CPU 特性不足、视图不可读等），**不要当作通过**。平台/架构专属探针仅在受支持的当前 OS/架构上编译与导出，不提供总是返回 `None` 的桩函数。

crate 同时提供分层聚合入口：

- 根模块 `lib_unknown_protect::detect()`（等价于 `detect::run()`）：运行当前启用 feature 下的全部模块探针；
- 模块入口 `detect::dbg::detect()`、`detect::sandbox::detect()`、`detect::vm::detect()`、`detect::hook::detect()`：只运行对应模块探针。

聚合入口按固定层序 `L0 → L4` 执行（低开销、低可观测性优先：纯 CPU/指令/PEB → 轻量环境/查询 → 中等 API/枚举 → 重解析扫描 → 侵入/阻塞探针），层内顺序在运行期随机化。风险语义令牌（`false`）的评分会累加，累计达到 `230` 时立即返回风险令牌（`false`，分数 `255`）；高确定性探针的单项评分不低于 `230`，可单项触发风险；低/中置信度探针需组合累加触发。`None` 跳过且不计分；内部令牌校验失败或探针表超出单层容量时 fail-closed 返回 `255` 分风险令牌。全部层执行完仍未达到阈值时返回通过语义令牌（低字节为剩余累计分，仅诊断用途）；所有探针均为 `None` 时返回 `None`。

> 聚合入口包含 L4 探针（如 `ptrace_traceme`、`clock_drift`、`wmf::check` 与 Windows 全模块扫描），可能存在 fork/ptrace、同步休眠、COM/临时文件或较长耗时；`unexpected_libs` 仍需调用方预先初始化基线。显式别名 `maps_suspicious` 与参数化变体 `plt_got_with_policy` 不重复注册进调度表，其余模块探针（含 `unix::maps::anonymous_rwx`）均纳入聚合。

crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作。

## 快速开始

```toml
[dependencies]
lib-unknown-protect = "0.9"
```

```rust
# #[cfg(all(
#     feature = "protect-dbg",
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
#     feature = "protect-dbg",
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
#     feature = "protect-sandbox",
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
#     feature = "protect-sandbox",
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
# #[cfg(all(feature = "protect-vm", any(target_arch = "x86", target_arch = "x86_64")))]
# fn main() {
use lib_unknown_protect::detect::vm;
let _ = vm::hypervisor_signature();
# }
# #[cfg(not(all(feature = "protect-vm", any(target_arch = "x86", target_arch = "x86_64"))))]
# fn main() {}
```

```rust
# #[cfg(all(
#     feature = "protect-hook",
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
#     feature = "protect-hook",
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
| `detect::dbg` | `protect-dbg` | Linux/Android 受支持架构：`tracer_pid`、`wchan`、`suspicious_dylibs`、`ptrace_traceme`、`env`；macOS x86_64/aarch64：`sysctl_ptrace`、`suspicious_dylibs`、`env`；Windows 受支持架构：`is_debugger_present`、`remote_debugger_present`、`debug_port`、`debug_object`、`debug_flags`、`peb_being_debugged`（`peb_nt_global_flag` 仅 x86_64/x86，`hardware_breakpoints` 仅 x86_64） |
| `detect::sandbox` | `protect-sandbox` | `clock_drift`、`env_identity_mismatch`（Linux/Android/macOS/Windows 受支持架构） |
| `detect::vm` | `protect-vm` | 按当前 OS/架构条件编译：x86/x86_64：`hypervisor_signature`、`hypervisor_leaf_consistent`、`cpuid_vbox_hypervisor`、`cpuid_virtual_brand`、`cpuid_identity_consistent`；x86_64：`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`；AArch64 小端 Linux/Android：`lse_signed_minmax`、`arm64_dt_hypervisor`；Linux/Android 受支持架构：`sysfs_hypervisor_type`；Linux/Android 或 Windows：`dmi_fingerprint`、`pci_virtual_device`；Linux/Android/macOS/Windows 受支持架构：`env_fingerprint`；Windows x86_64/x86/aarch64：`windows_scsi_vbox_device`、`windows_vbox_usb_device`、`windows_storage_vbox_ident`、`windows_acpi_hypervisor_vendor`、`windows_acpi_oem_fingerprint`、`windows_guest_additions_registry`、`windows_guest_additions_files`、`windows_mac_oui_virtualbox`、`windows_vbox_shared_folder`、`windows_vbox_ga_iso_label`、`wine_signature`、`wmf::check`；macOS：`hypervisor_present` |
| `detect::hook::pattern` | `protect-hook` | `classify_patch` 等平台无关纯逻辑函数（不返回令牌；跳转链/trampoline 校验为内部实现） |
| `detect::hook::unix` | `protect-hook` | 仅 Linux/Android 受支持架构：`maps::maps`、`maps::maps_suspicious`、`maps::anonymous_rwx`、`maps::unexpected_libs`、`maps::init_baseline`、`maps::reset_baseline`、`fd::fd` |
| `detect::hook::linux` | `protect-hook` | 仅 Linux/Android 受支持架构：`integrity::{prologue_self, prologue_libs, text_integrity}`、`smaps::page_private`、`got::got` |
| `detect::hook::android` | `protect-hook` | 仅 Linux/Android 受支持架构：`named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy` |
| `detect::hook::macos` | `protect-hook` | 仅 macOS x86_64/aarch64：`text_permissions`、`dyld_images`、`csops_status` |
| `detect::hook::windows` | `protect-hook` | 仅 Windows x86_64/x86/aarch64：`exports::{ntdll_stubs, export_prologue, dbg_api_integrity}`、`tables::{eat, iat}`、`memory::{private_exec_pages, text_integrity}` |


## 特性标志

| Feature | 默认 | 说明 |
|:--------|:----:|:-----|
| `default` | ✅ | 等于 `["protect"]` |
| `protect` | ✅ | 等于 `["protect-dbg","protect-sandbox","protect-vm","protect-hook"]`（全部探针特性） |
| `protect-dbg` | ✅ | 反调试探针 |
| `protect-sandbox` | ✅ | 沙箱探针：时钟漂移、用户名/主机名不一致检测 |
| `protect-vm` | ✅ | 虚拟化 / 模拟执行探针与 Windows WMF 硬件编码器探针 |
| `protect-hook` | ✅ | 运行时 hook / 完整性探针 |
| `alloc` | ✅ | 堆分配支持，各探针特性会自动启用 |


## 测试分层与人工验证

本 crate 的自动化测试按可信度分为以下层级：

- **纯逻辑/解析器单元测试**：覆盖边界、畸形输入与状态机规则；使用的字节/字符串夹具均为手写合成样本（见 `tests/fixtures/README.md`），不代表真实二进制、固件或系统状态。
- **令牌契约冒烟测试**：统一以 `smoke_` 前缀命名，仅验证探针可调用、不 panic 且返回令牌可通过 `lib_unknown_opaque::verify`；`if let Some` / `flatten` 形式允许 `None`，不验证检测结论。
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

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
