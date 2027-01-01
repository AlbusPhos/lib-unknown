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
            lateout("x1") _,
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
            lateout("x1") _,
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
            inout("x1") a2 => _,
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
            inout("x1") a2 => _,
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
            inout("x1") a2 => _,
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
            inout("x1") a2 => _,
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
            inout("x1") a2 => _,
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
            lateout("x1") _,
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
            inout("x1") a2 => _,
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
            inout("x1") a2 => _,
            in("x2") a3,
            in("x3") a4,
            options(nostack)
        );
    }

    ret
}

/// 执行 `mach_msg2_trap`（8 参数，aarch64 全部使用 `x0`–`x7`）。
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

    // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定。
    unsafe {
        core::arch::asm!(
            "svc #0x80",
            in("x16") 47usize.wrapping_neg(),
            inlateout("x0") data => ret,
            inout("x1") options => _,
            in("x2") msgh_bits_and_send_size,
            in("x3") msgh_remote_and_local_port,
            in("x4") msgh_voucher_and_id,
            in("x5") desc_count_and_rcv_name,
            in("x6") rcv_size_and_priority,
            in("x7") timeout,
            options(nostack)
        );
    }

    ret
}
