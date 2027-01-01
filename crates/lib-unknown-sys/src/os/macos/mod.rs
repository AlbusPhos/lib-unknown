// SPDX-License-Identifier: MPL-2.0

//! macOS 特有系统封装。
//!
//! 仅收录 XNU / dyld 特有语义、无法放入 [`crate::os::unix`] 的接口：
//!
//! - `errno`：macOS 的常用 `errno` 数值；
//! - `mach`：Mach 任务与虚拟机原语（`task_info` / `mach_vm_region` /
//!   `mach_vm_protect`）；
//! - `mach_exc`：Mach 异常端口、消息与线程状态原语；
//! - `process`：XNU 的双寄存器 `fork` 返回约定与 `csops` 代码签名查询；
//! - `sysctl`：`sysctl` / `sysctlbyname` 内核参数查询与设置；
//! - `dyld`：dyld 已加载 Mach-O 镜像枚举。
//!
//! 需要启用 `"sys-unix"` 特性。

pub mod dyld;
pub mod errno;
pub mod mach;
pub mod mach_exc;
pub mod process;
pub mod sysctl;
