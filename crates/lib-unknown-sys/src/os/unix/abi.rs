// SPDX-License-Identifier: MPL-2.0

//! Unix 平台 ABI：标量类型别名、动态加载器函数指针类型与 `dlopen` 标志位。
//!
//! 本模块只包含纯类型与常量，不含任何逻辑；[`crate::resolve`] 的自动加载实现
//! 与本层的高层封装共用这些定义，避免在多处重复书写 ABI 签名。

use core::ffi::{c_char, c_int, c_void};

/// Unix 文件描述符（与 C 的 `int` 同宽；负值为无效描述符）。
pub type RawFd = c_int;

/// Unix 进程 / 线程 ID（`pid_t`）。
pub type Pid = c_int;

/// 文件偏移（`off_t`；32 位目标上为 32 位有符号整数）。
pub type Off = isize;

/// 文件权限位（`mode_t`；macOS 内核只取低 16 位）。
pub type Mode = u32;

/// `openat` 的「相对当前工作目录」描述符。
pub const AT_FDCWD: RawFd = crate::syscall::flags::AT_FDCWD as RawFd;

/// `dlopen` 的函数指针类型。
pub type DlopenFn = unsafe extern "C" fn(filename: *const c_char, flags: c_int) -> *mut c_void;

/// `dlclose` 的函数指针类型。
pub type DlcloseFn = unsafe extern "C" fn(handle: *mut c_void) -> c_int;

/// `dlsym` 的函数指针类型。
pub type DlsymFn = unsafe extern "C" fn(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;

/// `malloc` 的函数指针类型。
pub type MallocFn = unsafe extern "C" fn(size: usize) -> *mut c_void;

/// `calloc` 的函数指针类型。
pub type CallocFn = unsafe extern "C" fn(count: usize, size: usize) -> *mut c_void;

/// `realloc` 的函数指针类型。
pub type ReallocFn = unsafe extern "C" fn(ptr: *mut c_void, size: usize) -> *mut c_void;

/// `free` 的函数指针类型。
pub type FreeFn = unsafe extern "C" fn(ptr: *mut c_void);

/// `posix_memalign` 的函数指针类型。
pub type PosixMemalignFn =
    unsafe extern "C" fn(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;

/// `dlopen` 标志：延迟解析未定义符号（首次使用时解析）。
pub const RTLD_LAZY: c_int = 0x1;

/// `dlopen` 标志：立即解析所有未定义符号，失败时返回错误。
pub const RTLD_NOW: c_int = 0x2;

/// `dlopen` 标志：将库的符号加入进程全局符号作用域。
#[cfg(target_os = "macos")]
pub const RTLD_GLOBAL: c_int = 0x8;
/// `dlopen` 标志：将库的符号加入进程全局符号作用域。
#[cfg(not(target_os = "macos"))]
pub const RTLD_GLOBAL: c_int = 0x100;

/// `dlopen` 标志：仅检查库是否已加载，不实际加载新库。
#[cfg(target_os = "macos")]
pub const RTLD_NOLOAD: c_int = 0x10;
/// `dlopen` 标志：仅检查库是否已加载，不实际加载新库。
#[cfg(not(target_os = "macos"))]
pub const RTLD_NOLOAD: c_int = 0x4;

/// `dlopen` 标志：符号不进入全局命名空间。
#[cfg(target_os = "macos")]
pub const RTLD_LOCAL: c_int = 0x4;
/// `dlopen` 标志：符号不进入全局命名空间（Linux / Android 上为 0，即默认值）。
#[cfg(not(target_os = "macos"))]
pub const RTLD_LOCAL: c_int = 0;

/// `dlopen` 标志：失败路径仍会 `dlclose`，但让已加载镜像保持映射，避免带后台
/// 线程的库在卸载后访问已释放代码；命中后也天然保持有效。
#[cfg(target_os = "macos")]
pub const RTLD_NODELETE: c_int = 0x80;
/// `dlopen` 标志：失败路径仍会 `dlclose`，但让已加载镜像保持映射（Linux / Android）。
#[cfg(not(target_os = "macos"))]
pub const RTLD_NODELETE: c_int = 0x1000;
