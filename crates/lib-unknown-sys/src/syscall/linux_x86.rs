// SPDX-License-Identifier: MPL-2.0

//! Linux/Android x86（32 位）裸系统调用实现。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "int 0x80",
            in("eax") n,
            lateout("eax") ret,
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
            "int 0x80",
            in("eax") n,
            in("ebx") a1,
            lateout("eax") ret,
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
            "int 0x80",
            in("eax") n,
            in("ebx") a1,
            in("ecx") a2,
            lateout("eax") ret,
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
            "int 0x80",
            in("eax") n,
            in("ebx") a1,
            in("ecx") a2,
            in("edx") a3,
            lateout("eax") ret,
            options(nostack)
        );
    }

    ret
}

// esi 被 LLVM 内部占用，不可作为显式操作数，只能手动 push/mov/pop 传递，
// 因此不能再用 options(nostack)。
#[poly(inline = 0.9)]
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "push esi",
            "mov esi, {a4}",
            "int 0x80",
            "pop esi",
            a4 = in(reg) a4,
            in("eax") n,
            in("ebx") a1,
            in("ecx") a2,
            in("edx") a3,
            lateout("eax") ret,
        );
    }

    ret
}

// esi 被 LLVM 内部占用，不可作为显式操作数，只能手动 push/mov/pop 传递，
// 因此不能再用 options(nostack)。
#[poly(inline = 0.9)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 陷入内核，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "push esi",
            "mov esi, {a4}",
            "int 0x80",
            "pop esi",
            a4 = in(reg) a4,
            in("eax") n,
            in("ebx") a1,
            in("ecx") a2,
            in("edx") a3,
            in("edi") a5,
            lateout("eax") ret,
        );
    }

    ret
}

// int 0x80 六参数约定的第 6 个参数放在 ebp，而 ebp/rbp 等帧指针寄存器被
// rustc 显式禁止用作内联汇编的显式寄存器操作数（会直接编译报错）。
// 同时 a4/a6 模板寄存器可能与 ESI/EBP 别名，不能直接先写一个再读另一个；
// 这里先把两者压栈，再从栈上装入 ESI/EBP。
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
            "push ebp",
            "push esi",
            "push {a4}",
            "push {a6}",
            "mov ebp, [esp]",
            "mov esi, [esp + 4]",
            "add esp, 8",
            "int 0x80",
            "pop esi",
            "pop ebp",
            a6 = in(reg) a6,
            a4 = in(reg) a4,
            inout("eax") n => ret,
            in("ebx") a1,
            in("ecx") a2,
            in("edx") a3,
            in("edi") a5,
        );
    }

    ret
}
