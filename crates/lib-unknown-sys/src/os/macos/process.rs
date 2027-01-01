// SPDX-License-Identifier: MPL-2.0

//! macOS 进程封装：XNU 双寄存器 `fork` 返回约定与 `csops` 代码签名查询。

use crate::os::unix::abi::Pid;
use crate::os::unix::errno::{SysResult, as_pid};
use crate::resolve::resolve_now;
use crate::syscall::constants;
use core::ffi::{c_int, c_void};
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::macos::process");

fn missing(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

/// 查询或修改进程代码签名状态（Darwin `csops`）。
///
/// `ops` 为 `CS_OPS_*` 操作码（例如 `CS_OPS_STATUS` 为 0），`buf` 作为
/// `useraddr`/`usersize` 传给内核。`CS_OPS_STATUS` 要求 4 字节缓冲区并写回
/// 进程代码签名标志；其他操作码的缓冲区布局与长度要求由 XNU 定义。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - 解析不到 libSystem 的 `csops` 时返回 [`ErrType::Other`]；
/// - 内核拒绝（权限不足、缓冲区长度不符或操作码未知）时返回
///   [`ErrType::SysCallRet`]（正值 errno）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::process::csops;
/// use lib_unknown_sys::os::unix::process::getpid;
///
/// let mut status = [0u8; 4];
/// csops(getpid(), 0, &mut status).expect("csops(CS_OPS_STATUS)");
/// ```
#[poly]
pub fn csops(pid: Pid, ops: u32, buf: &mut [u8]) -> SysResult {
    type Fn = unsafe extern "C" fn(c_int, u32, *mut c_void, usize) -> c_int;
    // SAFETY: 解析到的符号为 libSystem `csops`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"csops") }.ok_or_else(|| missing("csops"))?;
    // SAFETY: `buf` 为有效可写切片且长度如实传入；`pid` 与 `ops` 按值传递，
    // 非法值由内核返回错误。
    let ret = unsafe { function(pid, ops, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
    if ret != 0 {
        let code = crate::os::unix::errno::current_errno();
        return Err(Error::new(MODULE, ErrType::SysCallRet(code as isize)));
    }
    Ok(())
}

/// 发起 XNU `fork` 并归一化双寄存器返回值。
///
/// XNU 的 `fork` 在首个返回值寄存器给出子进程 PID，并通过第二个寄存器区分
/// 父子进程（父进程为 0，子进程非 0）。本函数把它折叠为与
/// [`crate::os::unix::process::fork`] 一致的语义：父进程返回子进程 PID，
/// 子进程返回 0。
///
/// # Safety
///
/// 与 [`crate::os::unix::process::fork`] 相同：多线程进程中子进程只复制调用线程，
/// 在 `execve` 或 `_exit` 之前只能执行 async-signal-safe 操作。
pub(crate) unsafe fn fork() -> SysResult<Pid> {
    // XNU 的 fork 在 rax 返回子进程 PID，并通过 rdx 区分父子：
    // rdx == 0 表示父进程，非 0 表示子进程。
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `FORK` 为合法调用号；仅使用寄存器返回值，不触碰用户内存。
    unsafe {
        let rax: isize;
        let rdx: usize;
        let sys_num = constants::FORK | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "xor edx, edx",
            "2:",
            in("rax") sys_num,
            lateout("rax") rax,
            lateout("rdx") rdx,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        let pid = as_pid(rax)?;
        Ok(if rdx != 0 { 0 } else { pid })
    }

    // XNU 的 fork 在 x0 返回子进程 PID，并通过 x1 区分父子：
    // x1 == 0 表示父进程，非 0 表示子进程。
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `FORK` 为合法调用号；仅使用寄存器返回值，不触碰用户内存。
    unsafe {
        let x0: isize;
        let x1: usize;
        core::arch::asm!(
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "mov x1, #0",
            "1:",
            in("x16") constants::FORK,
            lateout("x0") x0,
            lateout("x1") x1,
            options(nostack)
        );
        let pid = as_pid(x0)?;
        Ok(if x1 != 0 { 0 } else { pid })
    }
}
