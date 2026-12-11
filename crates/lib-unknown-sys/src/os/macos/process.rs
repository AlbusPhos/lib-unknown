// SPDX-License-Identifier: MPL-2.0

//! XNU 特有进程封装。

use crate::os::unix::abi::Pid;
use crate::os::unix::errno::{SysResult, as_pid};
use crate::syscall::constants;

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
