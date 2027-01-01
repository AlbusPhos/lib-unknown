// SPDX-License-Identifier: MPL-2.0

//! macOS x86_64 裸系统调用实现。
//!
//! Darwin 使用 BSD syscall 编号（`0x2000000 | n`），内核通过进位标志返回错误，
//! 此处将 `rax` 中的 errno 取负以对齐 Linux 的负 errno 约定。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall2(n: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            in("rsi") a2,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            in("rsi") a2,
            inout("rdx") a3 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            in("rsi") a2,
            inout("rdx") a3 => _,
            in("r10") a4,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            in("rsi") a2,
            inout("rdx") a3 => _,
            in("r10") a4,
            in("r8") a5,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall6(
    n: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        let sys_num = n | 0x2000000;
        core::arch::asm!(
            "syscall",
            "jnc 2f",
            "neg rax",
            "2:",
            in("rax") sys_num,
            in("rdi") a1,
            in("rsi") a2,
            inout("rdx") a3 => _,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

// =========================================================================
// Mach trap（Class 1）封装：与 BSD syscall 共用 `syscall` 指令，但调用号
// 编码为 `0x1000000 | trap_num`，且返回值是 `kern_return_t`，不做 errno 映射。
// =========================================================================

/// 执行 0 参数 Mach trap。
///
/// # Safety
///
/// `n` 必须是合法的 Mach trap 编号；调用者自行承担内核副作用。
#[poly(inline = 0.9)]
pub(crate) unsafe fn mach_trap0(n: usize) -> usize {
    let ret: usize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处只触发
    // `syscall`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 0x1000000usize | n,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            options(nostack)
        );
    }

    ret
}

/// 执行 2 参数 Mach trap。
///
/// # Safety
///
/// `n` 必须是合法的 Mach trap 编号，`a1`/`a2` 必须满足该 trap 的参数约束。
#[poly(inline = 0.9)]
pub(crate) unsafe fn mach_trap2(n: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处只触发
    // `syscall`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 0x1000000usize | n,
            in("rdi") a1,
            in("rsi") a2,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            options(nostack)
        );
    }

    ret
}

/// 执行 4 参数 Mach trap。
///
/// # Safety
///
/// `n` 必须是合法的 Mach trap 编号，所有参数必须满足该 trap 的约束。
#[poly(inline = 0.9)]
pub(crate) unsafe fn mach_trap4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处只触发
    // `syscall`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 0x1000000usize | n,
            in("rdi") a1,
            in("rsi") a2,
            inout("rdx") a3 => _,
            in("r10") a4,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

/// 执行 `mach_msg2_trap`（8 参数，x86_64 第 7、8 个参数在栈上）。
///
/// # Safety
///
/// `data` 必须指向在发送/接收期间有效的消息缓冲区；各参数必须与实际消息
/// 布局一致；端口名必须是当前任务内的合法端口。
#[allow(clippy::too_many_arguments)]
#[poly(inline = 0.9)]
pub(crate) unsafe fn mach_msg2_trap(
    data: usize,
    options: u64,
    msgh_bits_and_send_size: u64,
    msgh_remote_and_local_port: u64,
    msgh_voucher_and_id: u64,
    desc_count_and_rcv_name: u64,
    rcv_size_and_priority: u64,
    timeout: u64,
) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定。第 7、8 个参数
    // 通过栈传递，依次为 `rcv_size_and_priority`、`timeout`；不使用
    // `options(nostack)`，避免编译器使用会被 `push` 覆盖的 red zone。
    unsafe {
        core::arch::asm!(
            "push {timeout}",
            "push {rcv_size_and_priority}",
            "syscall",
            "add rsp, 16",
            in("rax") 0x1000000usize | 47,
            in("rdi") data,
            in("rsi") options,
            inout("rdx") msgh_bits_and_send_size => _,
            in("r10") msgh_remote_and_local_port,
            in("r8") msgh_voucher_and_id,
            in("r9") desc_count_and_rcv_name,
            timeout = in(reg) timeout,
            rcv_size_and_priority = in(reg) rcv_size_and_priority,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }

    ret
}
