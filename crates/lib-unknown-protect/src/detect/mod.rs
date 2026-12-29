//! 运行时检测探针分组。
//!
//! 各子模块按 Cargo 特性独立编译：
//! `dbg`（`protect-dbg`）：反调试探针；
//! `sandbox`（`protect-sandbox`）：沙箱探针（时钟漂移、用户名/主机名不一致）；
//! `vm`（`protect-vm`）：虚拟化 / 模拟执行与 Windows 硬件编码器探针；
//! `hook`（`protect-hook`）：运行时 hook 与完整性探针。

/// 探针公共的无分配字节 / 宽字符串匹配与裁剪工具。
pub(crate) mod util;

/// Windows 系统 DLL 显式加载与导出解析辅助（`protect-sandbox` / `protect-vm` 共用）。
#[cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    any(feature = "protect-sandbox", feature = "protect-vm")
))]
mod winapi;

/// 测试用临时文件/目录夹具与路径辅助。
#[cfg(test)]
pub(crate) mod test_support;

/// 反调试探针：Linux / Android / macOS / Windows 按目标平台自动选择实现。
#[cfg(feature = "protect-dbg")]
pub mod dbg;

/// Unix `/proc` 有界读取与 errno 解析公共原语（`protect-dbg` / `protect-hook` 共用）。
#[cfg(all(
    any(feature = "protect-dbg", feature = "protect-hook"),
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )
))]
pub(crate) mod unix_procfs;

/// 沙箱探针：时钟漂移检测。
#[cfg(feature = "protect-sandbox")]
pub mod sandbox;

/// 虚拟化与模拟执行纯探针及 Windows Media Foundation 硬件编码器检测。
#[cfg(feature = "protect-vm")]
pub mod vm;

/// 运行时 hook / 完整性探针（由 `protect-hook` 启用，`protect` 聚合默认包含）。
#[cfg(feature = "protect-hook")]
pub mod hook;
