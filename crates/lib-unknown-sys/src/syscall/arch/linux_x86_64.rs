// SPDX-License-Identifier: MPL-2.0

//! Linux/Android x86_64 裸系统调用实现。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 陷入内核，被覆盖的寄存器已全部通过 lateout(_) 显式声明，遵循裸 syscall ABI。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
            lateout("rax") ret,
            lateout("rcx") _, // syscall 指令硬件语义：rcx 保存返回地址，被内核覆盖
            lateout("r11") _, // syscall 指令硬件语义：r11 保存 RFLAGS，被内核覆盖
            options(nostack)
        );
    }

    ret
}

#[poly(inline = 0.9)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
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
