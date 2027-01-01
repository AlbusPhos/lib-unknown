// SPDX-License-Identifier: MPL-2.0

//! Linux / Android 特有进程封装。

use crate::os::unix::abi::Pid;
use crate::os::unix::errno::{SysResult, as_pid, as_sys_result, as_unit};
use crate::syscall::*;
use core::ffi::c_int;

#[allow(unused_imports)]
use lib_unknown_errors::ErrType; // 供文档链接使用
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

// 32 位 x86 的调用号；`syscall/constants/linux_x86.rs` 当前未收录这两个常量。
#[cfg(target_arch = "x86")]
const TGKILL_SYSCALL: usize = 270;
#[cfg(not(target_arch = "x86"))]
const TGKILL_SYSCALL: usize = constants::TGKILL;
#[cfg(target_arch = "x86")]
const PRCTL_SYSCALL: usize = 172;
#[cfg(not(target_arch = "x86"))]
const PRCTL_SYSCALL: usize = constants::PRCTL;

/// 以 `clone(SIGCHLD, 0, 0, 0, 0)` 实现 fork 语义。
///
/// aarch64 / riscv64 / loongarch64 的 Linux 内核没有 `FORK` 系统调用；向
/// `clone` 传入空子栈即得到 Copy-On-Write 的 fork 行为。父进程返回子进程 PID，
/// 子进程返回 0。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// 与 [`crate::os::unix::process::fork`] 相同：多线程进程中子进程只复制调用线程，
/// 在 `execve` 或 `_exit` 之前只能执行 async-signal-safe 操作。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::process::fork_via_clone;
///
/// // SAFETY: 调用方保证子进程只执行 async-signal-safe 操作。
/// let _ = unsafe { fork_via_clone() };
/// ```
///
/// # Errors
///
/// - 当进程数达到上限或内存不足时返回 [`ErrType::SysCallRet`]（内核 errno）。
pub unsafe fn fork_via_clone() -> SysResult<Pid> {
    // SAFETY: `CLONE` 为合法调用号；仅传标志与空指针（clone 传 0 栈即 fork 语义），
    // 不触碰用户内存；多线程语义由调用方保证。
    // clone(flags, child_stack, parent_tidptr, tls, child_tidptr)
    // stack 传 0 会触发 Copy-On-Write，与传统的 fork 行为一致。
    unsafe { as_pid(syscall5(constants::CLONE, flags::SIGCHLD, 0, 0, 0, 0)) }
}

/// 向指定线程发送信号（`tgkill`）。
///
/// `tgid` 为线程组 ID（进程 ID），`tid` 为目标线程 ID；`sig` 为信号编号，
/// 传 `0` 时只做存在性与权限检查、不投递信号。与 `kill` 不同，`tgkill` 要求
/// 同时给出线程组与线程 ID，当 `tid` 不属于 `tgid` 对应的线程组时返回 `ESRCH`，
/// 避免线程 ID 复用时误投递给其他进程。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::process::tgkill;
/// use lib_unknown_sys::os::unix::process::{getpid, gettid};
///
/// // sig = 0 只检查目标线程是否存在，不投递信号。
/// let _ = tgkill(getpid(), gettid(), 0);
/// ```
///
/// # Errors
///
/// - 当 `tid` 不存在或不属于 `tgid` 线程组时返回 [`ErrType::SysCallRet`]（`ESRCH`）。
/// - 当 `sig` 非法或调用方无权向目标发送信号时返回 [`ErrType::SysCallRet`]
///   （`EINVAL` / `EPERM`）。
#[poly(inline = 0.85)]
pub fn tgkill(tgid: Pid, tid: Pid, sig: c_int) -> SysResult {
    // SAFETY: `TGKILL` 为合法调用号；三个参数均按值传递，无指针参数。
    unsafe {
        as_unit(syscall3(
            TGKILL_SYSCALL,
            tgid as usize,
            tid as usize,
            sig as usize,
        ))
    }
}

/// 调用 `prctl` 查询或修改进程 / 线程属性。
///
/// `option` 为 `prctl` 选项号（常用值见 [`consts`]），`arg2`~`arg5` 的含义与
/// 类型取决于 `option`，按原样以机器字宽传给内核。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// `prctl` 的变参语义由内核按 `option` 解释，调用方必须保证：
/// - `arg2`~`arg5` 的数量、数值与顺序符合 `option` 的约定；
/// - 作为指针传入的参数在调用期间有效且可读；内核会写入的参数必须指向
///   可写且足够大的内存；
/// - 不会通过未初始化的指针或越界长度让内核读写调用方无权访问的内存。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::linux::process::{consts, prctl};
///
/// // SAFETY: `PR_GET_DUMPABLE` 不接收指针参数。
/// let _ = unsafe { prctl(consts::PR_GET_DUMPABLE, 0, 0, 0, 0) };
/// ```
///
/// # Errors
///
/// - 当 `option` 未知或参数值非法时返回 [`ErrType::SysCallRet`]（`EINVAL`）。
/// - 当调用方权限不足或指针参数无效时返回 [`ErrType::SysCallRet`]
///   （`EPERM` / `EFAULT`）。
#[poly(inline = 0.85)]
pub unsafe fn prctl(
    option: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> SysResult<isize> {
    // SAFETY: `PRCTL` 为合法调用号；变参语义与指针有效性由调用方按 `option` 保证。
    unsafe { as_sys_result(syscall5(PRCTL_SYSCALL, option, arg2, arg3, arg4, arg5)) }
}

/// 常用 `prctl(2)` 选项号。
///
/// 取值与 Linux UAPI `linux/prctl.h` 一致；仅收录常用选项，完整列表见内核头文件。
pub mod consts {
    /// `PR_SET_PDEATHSIG`：设置父进程终止时发送给本进程的信号，`arg2` 为信号编号。
    pub const PR_SET_PDEATHSIG: usize = 1;
    /// `PR_GET_PDEATHSIG`：读取父进程终止时发送的信号，结果写入 `arg2` 指向的 `c_int`。
    pub const PR_GET_PDEATHSIG: usize = 2;
    /// `PR_GET_DUMPABLE`：查询进程的 `dumpable` 标志（返回 0 或 1）。
    pub const PR_GET_DUMPABLE: usize = 3;
    /// `PR_SET_DUMPABLE`：设置进程的 `dumpable` 标志，`arg2` 为 0 或 1。
    pub const PR_SET_DUMPABLE: usize = 4;
    /// `PR_GET_KEEPCAPS`：查询 `keep capabilities` 标志（返回 0 或 1）。
    pub const PR_GET_KEEPCAPS: usize = 7;
    /// `PR_SET_KEEPCAPS`：设置 `keep capabilities` 标志，`arg2` 为 0 或 1。
    pub const PR_SET_KEEPCAPS: usize = 8;
    /// `PR_SET_NAME`：设置线程名，`arg2` 指向以 NUL 结尾的字符串（最多 16 字节含 NUL）。
    pub const PR_SET_NAME: usize = 15;
    /// `PR_GET_NAME`：读取线程名，写入 `arg2` 指向的至少 16 字节缓冲区。
    pub const PR_GET_NAME: usize = 16;
    /// `PR_GET_SECCOMP`：查询 seccomp 模式（返回 0 / 1 / 2）。
    pub const PR_GET_SECCOMP: usize = 21;
    /// `PR_SET_SECCOMP`：设置 seccomp 模式，`arg2` 为模式，`arg3` 依模式为过滤器指针等。
    pub const PR_SET_SECCOMP: usize = 22;
    /// `PR_CAPBSET_READ`：查询能力边界集是否包含 `arg2` 指定的能力，返回 0 或 1。
    pub const PR_CAPBSET_READ: usize = 23;
    /// `PR_CAPBSET_DROP`：从能力边界集中删除 `arg2` 指定的能力。
    pub const PR_CAPBSET_DROP: usize = 24;
    /// `PR_SET_SECUREBITS`：设置 securebits 位掩码，`arg2` 为新掩码。
    pub const PR_SET_SECUREBITS: usize = 28;
    /// `PR_SET_CHILD_SUBREAPER`：设置当前进程是否为 child subreaper，`arg2` 为非 0 / 0。
    pub const PR_SET_CHILD_SUBREAPER: usize = 36;
    /// `PR_GET_CHILD_SUBREAPER`：查询 child subreaper 状态，结果写入 `arg2` 指向的 `c_int`。
    pub const PR_GET_CHILD_SUBREAPER: usize = 37;
    /// `PR_SET_NO_NEW_PRIVS`：设置 `no_new_privs` 标志，`arg2` 必须为非 0 且不可撤销。
    pub const PR_SET_NO_NEW_PRIVS: usize = 38;
    /// `PR_GET_NO_NEW_PRIVS`：查询 `no_new_privs` 标志（返回 0 或 1）。
    pub const PR_GET_NO_NEW_PRIVS: usize = 39;
    /// `PR_GET_TID_ADDRESS`：读取线程的 `clear_child_tid` 地址，结果写入 `arg2` 指向的指针变量。
    pub const PR_GET_TID_ADDRESS: usize = 40;
    /// `PR_SET_THP_DISABLE`：设置是否禁用透明大页，`arg2` 为非 0 / 0。
    pub const PR_SET_THP_DISABLE: usize = 41;
    /// `PR_GET_THP_DISABLE`：查询透明大页禁用标志（返回 0 或 1）。
    pub const PR_GET_THP_DISABLE: usize = 42;
    /// `PR_CAP_AMBIENT`：操作能力环境集（ambient capabilities），`arg2` 为子操作编号。
    pub const PR_CAP_AMBIENT: usize = 47;
}
