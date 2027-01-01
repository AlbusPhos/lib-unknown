// SPDX-License-Identifier: MPL-2.0

//! Unix 平台相关的薄系统封装。
//!
//! 本模块在 [`crate::syscall`] 的裸汇编接口之上补齐 errno 映射，并按语义拆分为：
//!
//! - [`abi`]：动态加载器 C ABI 的函数指针类型与标志位；
//! - `env`：环境变量读取与修改（需启用 `"sys-env"` 特性）；
//! - [`errno`]：[`SysResult`] 与原始返回值映射；
//! - `heap`：libc 堆函数原语 `malloc` / `calloc` / `realloc` / `free` /
//!   `posix_memalign`（需启用 `"sys-heap"` 特性）；
//! - [`fd`]：文件描述符读写、关闭与定位；
//! - [`fs`]：路径打开；
//! - [`mm`]：内存映射；
//! - [`module`]：动态库加载与按模块导出解析（`dlopen` / `dlsym` / `dlclose`）；
//! - [`net`]：套接字；
//! - [`poll`]：`poll` 事件轮询；
//! - [`process`]：进程、线程与调试操作；
//! - `signal`：POSIX 信号安装、备用栈与原始上下文 ABI（Linux/Android x86_64/aarch64/riscv64/loongarch64、macOS）。
//!
//! 这里保留原始 OS 错误码与平台 ABI，不做跨平台抽象；需要可移植、std 风格的
//! 接口时请使用 crate 根的 `io` / `fs` 等高层模块。调用号、标志位与 `ptrace`
//! 请求号仍由 [`crate::syscall`] 提供。
//!
//! 需要启用 `"sys-unix"` 特性；仅在受 [`crate::syscall`] 支持的 Unix 目标上存在。

pub mod abi;
#[cfg(feature = "sys-fs")]
pub(crate) mod dir;
#[cfg(feature = "sys-env")]
pub mod env;
pub mod errno;
pub mod fd;
pub mod fs;
#[cfg(feature = "sys-heap")]
pub mod heap;
#[cfg(feature = "sys-fs")]
pub(crate) mod meta;
pub mod mm;
pub mod module;
pub mod net;
pub mod poll;
pub mod process;
#[cfg(any(
    target_os = "macos",
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    )
))]
pub mod signal;
#[cfg(any(feature = "sys-time", feature = "sys-thread"))]
pub(crate) mod time;

pub use super::SysResult;
