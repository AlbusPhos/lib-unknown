//! 运行时检测探针分组。
//!
//! 各子模块按 Cargo 特性独立编译：
//! `dbg`（`protect-dbg`）：反调试探针；
//! `sandbox`（`protect-sandbox`）：沙箱探针（时钟漂移）；
//! `vm`（`protect-vm`）：虚拟化 / 模拟执行与 Windows 硬件编码器探针；
//! `hook`（`protect-hook`）：运行时 hook 与完整性探针。

/// 反调试探针：Linux / Android / macOS / Windows 按目标平台自动选择实现。
#[cfg(feature = "protect-dbg")]
pub mod dbg;

/// 沙箱探针：时钟漂移检测。
#[cfg(feature = "protect-sandbox")]
pub mod sandbox;

/// 虚拟化与模拟执行纯探针及 Windows Media Foundation 硬件编码器检测。
#[cfg(feature = "protect-vm")]
pub mod vm;

/// 运行时 hook / 完整性探针（默认关闭，需显式启用 `protect-hook`）。
#[cfg(feature = "protect-hook")]
pub mod hook;
