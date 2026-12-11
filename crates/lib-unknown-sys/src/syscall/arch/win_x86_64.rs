// SPDX-License-Identifier: MPL-2.0

//! Windows x86_64 裸系统调用实现。
//!
//! NT 系统调用号放在 `rax`；前 4 个参数走 `r10`/`rdx`/`r8`/`r9`（`rcx` 被
//! `syscall` 指令占用作返回地址），第 5 个及以后的参数放在 Shadow Space 之后
//! 的栈槽位。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("r10") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            options(nostack)
        );
    }

    ret
}

// Windows x64 NT syscall：第 1 个参数放在 r10（因 rcx 被 syscall 指令占用作
// 返回地址）。内核将 r10/rdx/r8/r9 视为易失寄存器（scratch），并不保证
// 保留其原值，因此对"作为输入使用过"的寄存器必须用 inout(..)=>_ 声明为
// "输入后即作废"，未使用到的则用 lateout(_) 声明为纯粹的破坏。
#[poly(inline = 0.9)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
            inout("r10") a1 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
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
        core::arch::asm!(
            "syscall",
            in("rax") n,
            inout("r10") a1 => _,
            inout("rdx") a2 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("r8") _,
            lateout("r9") _,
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
        core::arch::asm!(
            "syscall",
            in("rax") n,
            inout("r10") a1 => _,
            inout("rdx") a2 => _,
            inout("r8") a3 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            lateout("r9") _,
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
        core::arch::asm!(
            "syscall",
            in("rax") n,
            inout("r10") a1 => _,
            inout("rdx") a2 => _,
            inout("r8") a3 => _,
            inout("r9") a4 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }

    ret
}

// Windows x64 NT syscall：前 4 个参数走 r10/rdx/r8/r9（均需按输入后作废处理），
// 第 5 个及以后的参数按 x64 调用约定放在 Shadow Space（0x20）之后的栈槽位，
// 此处手动开辟 0x30 字节栈空间并写入，不能再用 options(nostack)。
#[poly(inline = 0.9)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "sub rsp, 0x30",
            "mov [rsp+0x20], {a5}",
            "syscall",
            "add rsp, 0x30",
            a5 = in(reg) a5,
            in("rax") n,
            inout("r10") a1 => _,
            inout("rdx") a2 => _,
            inout("r8") a3 => _,
            inout("r9") a4 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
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
        core::arch::asm!(
            "sub rsp, 0x30",
            "mov [rsp+0x20], {a5}",
            "mov [rsp+0x28], {a6}",
            "syscall",
            "add rsp, 0x30",
            a5 = in(reg) a5,
            a6 = in(reg) a6,
            in("rax") n,
            inout("r10") a1 => _,
            inout("rdx") a2 => _,
            inout("r8") a3 => _,
            inout("r9") a4 => _,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }

    ret
}
