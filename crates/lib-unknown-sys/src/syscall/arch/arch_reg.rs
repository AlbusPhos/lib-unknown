// SPDX-License-Identifier: MPL-2.0

//! 同构寄存器传参架构的 `syscall0`–`syscall6` 实现。
//!
//! Linux/Android 的 `aarch64`、`riscv64`、`loongarch64` 与 Windows `aarch64`
//! 遵循相同的调用约定：调用号寄存器 + 连续参数寄存器 + 首个参数寄存器兼作
//! 返回值寄存器。差异仅在于陷入指令与寄存器名称，故由声明宏统一生成。

// 注意：寄存器名使用 `tt` 而非 `literal`。`asm!` 的显式寄存器位置要求原始
// 字符串 token；`literal` 片段经嵌套宏展开后会被视为插值节点而报错。
macro_rules! define_reg_syscalls {
    (
        $inst:literal,
        $nr:tt,
        $r0:tt,
        $r1:tt,
        $r2:tt,
        $r3:tt,
        $r4:tt,
        $r5:tt
    ) => {
        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall0(n: usize) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    lateout($r0) ret,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall2(n: usize, a1: usize, a2: usize) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    in($r1) a2,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    in($r1) a2,
                    in($r2) a3,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    in($r1) a2,
                    in($r2) a3,
                    in($r3) a4,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
        pub unsafe fn syscall5(
            n: usize,
            a1: usize,
            a2: usize,
            a3: usize,
            a4: usize,
            a5: usize,
        ) -> isize {
            let ret: isize;

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    in($r1) a2,
                    in($r2) a3,
                    in($r3) a4,
                    in($r4) a5,
                    options(nostack)
                );
            }

            ret
        }

        #[lib_unknown_polymorphism::poly(inline = 0.9)]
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

            // SAFETY: 调用前提由外层 `unsafe fn` 的 `# Safety` 文档约定；此处 asm
            // 直接触发陷入指令，被覆盖寄存器均已显式声明。
            unsafe {
                core::arch::asm!(
                    $inst,
                    in($nr) n,
                    inlateout($r0) a1 => ret,
                    in($r1) a2,
                    in($r2) a3,
                    in($r3) a4,
                    in($r4) a5,
                    in($r5) a6,
                    options(nostack)
                );
            }

            ret
        }
    };
}

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "aarch64"
    ),
    all(target_os = "windows", target_arch = "aarch64")
))]
define_reg_syscalls!("svc #0", "x8", "x0", "x1", "x2", "x3", "x4", "x5");

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "riscv64"
))]
define_reg_syscalls!("ecall", "a7", "a0", "a1", "a2", "a3", "a4", "a5");

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "loongarch64"
))]
define_reg_syscalls!("syscall 0", "$a7", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5");
