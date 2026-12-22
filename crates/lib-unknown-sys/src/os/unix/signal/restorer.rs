// SPDX-License-Identifier: MPL-2.0

//! `rt_sigreturn` 裸跳板。
//!
//! 信号处理函数返回时内核需要一个极小的跳板把控制权交回 `rt_sigreturn`，
//! 由内核恢复完整信号上下文。实现必须无栈帧、无编译器生成的 prologue/epilogue，
//! 因此使用 `#[unsafe(naked)]` 与 `naked_asm!`。

/// 返回裸跳板函数地址。
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn trampoline_addr() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        sys_rt_sigreturn as *const () as usize
    }
    #[cfg(target_arch = "aarch64")]
    {
        sys_rt_sigreturn as *const () as usize
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "x86_64"
))]
#[unsafe(naked)]
unsafe extern "C" fn sys_rt_sigreturn() {
    // SAFETY: naked 函数不建立栈帧；`rt_sigreturn` 需要从信号帧恢复全部寄存器，
    // 执行后不返回用户处理函数，而是由内核按被修改的 ucontext 恢复执行。
    core::arch::naked_asm!("mov rax, 15", "syscall");
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "aarch64"
))]
#[unsafe(naked)]
unsafe extern "C" fn sys_rt_sigreturn() {
    // SAFETY: naked 函数不建立栈帧；`rt_sigreturn` 从信号帧恢复全部寄存器。
    core::arch::naked_asm!("mov x8, #139", "svc #0");
}
