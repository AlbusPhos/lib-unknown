# lib-unknown-protect

> **no_std runtime protection probes: anti-debugging, anti-sandbox, and anti-VM for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-protect?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-protect)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-protect?logo=docs.rs)](https://docs.rs/lib-unknown-protect)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台支持)
[![License](https://img.shields.io/crates/l/lib-unknown-protect)](#开源协议-license)

`lib-unknown-protect` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供运行时检测探针：反调试、沙箱时钟漂移、虚拟化 / 模拟执行，以及进程内只读 hook / 完整性检测。

所有探针统一返回 `Option<u64>`：

- `Some(token)`：`lib_unknown_opaque::verify(token)` 返回 `Ok((true, _))` 表示检查通过，`Ok((false, _))` 表示命中风险，`Err(_)` 表示令牌损坏或被篡改。
- `None`：平台不支持、读取失败或无法判定，**不要当作通过**。

平台聚合入口（`detect::dbg::check`、`detect::hook::check`、`detect::hook::unix::dbi`、`detect::hook::macos::check`、`detect::hook::android::check`）把可判定探针令牌按逻辑与合并：`None` 不参与聚合，任意风险令牌使整体为 `false`，全部不可判定返回 `None`。不提供评分、阈值或策略阻断；需要时也可由调用方自行合并令牌（例如 `lib_unknown_opaque::token_and`）。

crate 始终以 `#![no_std]` 编译；需要堆分配的探针通过 `alloc` 工作。

## 快速开始

```toml
[dependencies]
lib-unknown-protect = "0.9"
```

```rust
# #[cfg(feature = "protect-dbg")]
# fn main() {
use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::dbg;

if let Some(token) = dbg::check(1) {
    // 验证令牌并读取结果；`false` 表示命中风险。
    assert!(verify(token).is_ok());
}
# }
# #[cfg(not(feature = "protect-dbg"))]
# fn main() {}
```

其它特性示例：

```rust
# #[cfg(feature = "protect-sandbox")]
# fn main() {
use lib_unknown_protect::detect::sandbox;
let _ = sandbox::clock_drift();
# }
# #[cfg(not(feature = "protect-sandbox"))]
# fn main() {}
```

```rust
# #[cfg(feature = "protect-vm")]
# fn main() {
use lib_unknown_protect::detect::vm;
let _ = vm::hypervisor_signature();
# }
# #[cfg(not(feature = "protect-vm"))]
# fn main() {}
```

```rust
# #[cfg(feature = "protect-hook")]
# fn main() {
use lib_unknown_protect::detect::hook;
let _ = hook::check(1);
let _ = hook::unix::maps::maps();
# }
# #[cfg(not(feature = "protect-hook"))]
# fn main() {}
```

可运行示例报告已启用探针：

```bash
# detect::dbg / detect::sandbox / detect::vm 探针
cargo run -p lib-unknown-protect --example report --all-features
# detect::hook 聚合入口与 pattern 分类示例
cargo run -p lib-unknown-protect --example hook_report --features protect-hook
```

## 探针概览

| 模块 | 特性 | 探针 |
|:-----|:-----|:-----|
| `detect::dbg` | `protect-dbg` | `check`（平台聚合）；Linux/Android：`tracer_pid`、`wchan`、`suspicious_dylibs`、`ptrace_traceme`；Windows：`is_debugger_present`、`remote_debugger_present`、`debug_port`、`debug_object`、`debug_flags`、`peb_being_debugged`、`peb_nt_global_flag`、`hardware_breakpoints`；Unix：`env` |
| `detect::sandbox` | `protect-sandbox` | `clock_drift` |
| `detect::vm` | `protect-vm` | `hypervisor_signature`、`hypervisor_leaf_consistent`、`cpuid_virtual_brand`、`cpuid_identity_consistent`、`bt_flags`、`fsin_inf`、`fprem_pc`、`stack_overflow`、`x87_control_word_anomaly`、`vex_three_operand`、`vminss_daz`、`lse_signed_minmax`、`dmi_fingerprint`、`pci_virtual_device`、`arm64_dt_hypervisor`、`sysfs_hypervisor_type`、`windows_acpi_hypervisor_vendor`、`hypervisor_present`、`wmf::check`（仅 Windows） |
| `detect::hook::check` | `protect-hook` | 平台聚合入口（Linux/Android/Windows 聚合核心与随机补充探针；macOS 委托 `macos::check`；其它目标 `None`） |
| `detect::hook::pattern` | `protect-hook` | `classify_patch` 等平台无关纯逻辑函数（不返回令牌；跳转链/trampoline 校验为内部实现） |
| `detect::hook::unix` | `protect-hook` | `maps::maps`、`maps::maps_suspicious`、`maps::anonymous_rwx`、`maps::unexpected_libs`、`fd::fd`、`dbi::{dbi, check}`（DBI 组合聚合） |
| `detect::hook::linux` | `protect-hook` | `integrity::{prologue, prologue_self, prologue_libs, text_integrity}`、`smaps::page_private`、`got::got` |
| `detect::hook::android` | `protect-hook` | `named_pages`、`maps_features`、`plt_got`、`plt_got_with_policy`、`check` |
| `detect::hook::macos` | `protect-hook` | `text_permissions`、`dyld_images`、`csops_status`、`check` |
| `detect::hook::windows` | `protect-hook` | `exports::{ntdll_stubs, export_prologue, dbg_api_integrity}`、`tables::{eat, iat}`、`memory::{private_exec_pages, text_integrity}` |

详细探针说明见 [HOOK_PROBES.md](HOOK_PROBES.md)。

## 特性标志

| Feature | 默认 | 说明 |
|:--------|:----:|:-----|
| `default` | ✅ | 等于 `["protect"]` |
| `protect` | ✅ | 等于 `["protect-dbg"]` |
| `protect-dbg` | ✅ | 反调试探针 |
| `protect-sandbox` | ❌ | 时钟漂移沙箱探针 |
| `protect-vm` | ❌ | 虚拟化 / 模拟执行探针与 Windows WMF 硬件编码器探针 |
| `protect-hook` | ❌ | 运行时 hook / 完整性探针 |
| `alloc` | ❌ | 堆分配支持，各探针特性会自动启用 |

## 平台支持

- **MSRV**：1.92（Edition 2024）；始终 `#![no_std]`，测试使用标准库。
- **`detect::dbg`**：Linux / Android 与 Windows 提供平台实现；macOS 与其它 Unix 仅提供 `env` 探针；其它目标返回 `None`。`ptrace_traceme` 需在单线程启动阶段调用。
- **`detect::sandbox`**：时钟漂移探针会同步休眠（典型约 60–120ms，最坏约 360ms），不要放在异步执行器或实时线程中。
- **`detect::vm`**：仅做用户态只读探测；x87 / AVX 探针会保存并恢复线程浮点状态。`wmf::check` 会初始化 COM / Media Foundation 并在临时目录创建临时文件，应在专用阻塞线程调用。
- **`detect::hook`**：只读、有界读取，不修改内存或安装信号处理器。`/proc` 截断、解析失败、基线缺失或平台不支持时返回 `None`。`protect-hook-advanced`、`linux::snapshot`、Android trampoline/线程名与 macOS 断点字/trampoline/匿名 RWX 探针已整体移除。

## 安全性

本 crate 用于授权安全研究、对抗性评估与受控载荷开发。所有 `unsafe` 块均附带 `// SAFETY:` 注释；探针结果为不可伪造的不透明令牌，校验失败时应按 fail-closed 处理。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
