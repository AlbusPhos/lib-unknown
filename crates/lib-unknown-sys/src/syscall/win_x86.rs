// SPDX-License-Identifier: MPL-2.0

//! Windows x86（32 位）裸系统调用实现。
//!
//! 通过 `int 0x2e` 触发 NT 系统调用，参数按栈传递，`edx` 指向参数块。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "int 0x2e",
            in("eax") n,
            lateout("eax") ret,
            lateout("ecx") _,
            lateout("edx") _,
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
        core::arch::asm!(
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 4",
            a1 = in(reg) a1,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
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
            "push {a2}",
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 8",
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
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
            "push {a3}",
            "push {a2}",
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 12",
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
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
            "push {a4}",
            "push {a3}",
            "push {a2}",
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 16",
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            a4 = in(reg) a4,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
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
        core::arch::asm!(
            "push {a5}",
            "push {a4}",
            "push {a3}",
            "push {a2}",
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 20",
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            a4 = in(reg) a4,
            a5 = in(reg) a5,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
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
            "push {a6}",
            "push {a5}",
            "push {a4}",
            "push {a3}",
            "push {a2}",
            "push {a1}",
            "mov edx, esp",
            "int 0x2e",
            "add esp, 24",
            a1 = in(reg) a1,
            a2 = in(reg) a2,
            a3 = in(reg) a3,
            a4 = in(reg) a4,
            a5 = in(reg) a5,
            a6 = in(reg) a6,
            inout("eax") n => ret,
            lateout("ecx") _,
            lateout("edx") _,
        );
    }

    ret
}
