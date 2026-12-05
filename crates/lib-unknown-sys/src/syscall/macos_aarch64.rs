// SPDX-License-Identifier: MPL-2.0

//! macOS aarch64 裸系统调用实现。
//!
//! Darwin ARM64 使用 `svc #0x80`，系统调用号放在 `x16`，内核通过进位标志返回
//! 错误，此处将 `x0` 中的 errno 取负以对齐 Linux 的负 errno 约定。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

#[poly(inline = 0.9)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm 直接
    // 触发陷入指令，被覆盖的寄存器已全部显式声明。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            lateout("x0") ret,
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
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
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
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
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
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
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
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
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
        core::arch::asm!(
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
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
        core::arch::asm!(
            "svc #0x80",
            "b.cc 1f",
            "neg x0, x0",
            "1:",
            in("x16") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
            in("x5") a6,
            options(nostack)
        );
    }

    ret
}

// =========================================================================
// Mach trap（Class 1）封装：`svc #0x80`，`x16` 传入负的 trap 号，返回
// `kern_return_t`，不做 errno 映射。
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
    // `svc #0x80`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            in("x16") n.wrapping_neg(),
            lateout("x0") ret,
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
    // `svc #0x80`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            in("x16") n.wrapping_neg(),
            inlateout("x0") a1 => ret,
            in("x1") a2,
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
    // `svc #0x80`，被覆盖的寄存器已显式声明。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            in("x16") n.wrapping_neg(),
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            options(nostack)
        );
    }

    ret
}

/// 执行 `mach_msg_trap`（7 参数，aarch64 全部使用 `x0`–`x6`）。
///
/// # Safety
///
/// `msg` 必须指向在发送/接收期间有效的消息缓冲区；`send_size`/`rcv_size` 必须
/// 与实际缓冲区匹配；端口名必须是当前任务内的合法端口。
#[poly(inline = 0.9)]
pub(crate) unsafe fn mach_msg_trap(
    msg: usize,
    option: usize,
    send_size: usize,
    rcv_size: usize,
    rcv_name: usize,
    timeout: usize,
) -> isize {
    let ret: isize;

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；第 7 个参数
    // `notify` 固定为 `MACH_PORT_NULL`。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            in("x16") 31usize.wrapping_neg(),
            inlateout("x0") msg => ret,
            in("x1") option,
            in("x2") send_size,
            in("x3") rcv_size,
            in("x4") rcv_name,
            in("x5") timeout,
            in("x6") 0usize,
            options(nostack)
        );
    }

    ret
}
