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
            in("rdx") a3,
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
            in("rdx") a3,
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
            in("rdx") a3,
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
            in("rdx") a3,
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
