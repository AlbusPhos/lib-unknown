// SPDX-License-Identifier: MPL-2.0

//! 内部崩溃处置路径，供 `runtime_lock::periodic_detect_with_crash` 在门禁未通过时调用。

#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
use core::arch::asm;
use core::hint::black_box;
use core::mem;
use core::slice;
use lib_unknown_opaque::{opaque_false, opaque_true, verify_with_false, verify_with_true};
use lib_unknown_polymorphism::const_random;

type CrashTarget =
    fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64);

fn panic(x: u64) {
    verify_with_true(opaque_true!(x), (), |_| core::panic!(""));
}

fn trap(x: u64) {
    verify_with_false(opaque_false!(x), (), |_| {
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        ))]
        {
            // SAFETY: 该路径仅在假令牌校验通过时触发，故意执行不可恢复的陷阱指令以终止进程。
            unsafe {
                #[cfg(all(
                    target_os = "windows",
                    any(target_arch = "x86", target_arch = "x86_64")
                ))]
                asm!("int 0x29", in("ecx") 7u32, options(noreturn));
                #[cfg(all(
                    not(target_os = "windows"),
                    any(target_arch = "x86", target_arch = "x86_64")
                ))]
                asm!("ud2", options(noreturn));

                #[cfg(target_arch = "aarch64")]
                asm!("udf #0", options(noreturn));

                #[cfg(target_arch = "riscv64")]
                asm!("unimp", options(noreturn));
            }
        }
        #[cfg(not(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        {
            core::panic!("");
        }
    });
}
fn run_unknown(x: u64) {
    verify_with_false(opaque_false!(x), x, |x| {
        static S: &str = "";
        let ptr = S
            .as_ptr()
            .wrapping_add(black_box((x ^ const_random!()) as usize));

        // SAFETY: 本函数属于故意破坏控制流的崩溃路径；将受混淆的地址位解释为函数指针并调用，
        // 触发后进程可崩溃。
        let func: CrashTarget = unsafe { mem::transmute_copy(black_box(&ptr)) };
        func(x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x);
    });
}

fn wipe(x: u64) {
    verify_with_false(opaque_false!(x), x, |a| {
        let x = [0u8; 1];
        let x = x.as_ptr();
        // SAFETY: 本函数属于崩溃/擦除路径，故意构造越界可变切片；仅在触发后使用，不承诺内存安全。
        let stack = unsafe { slice::from_raw_parts_mut(x as *mut u8, a as usize) };
        let x = stack.as_mut_ptr();
        for i in 0..black_box(a as usize) {
            // SAFETY: 同上，故意对越界地址执行 volatile 写入以触发异常或破坏栈数据。
            unsafe {
                core::ptr::write_volatile(x.add(i), black_box(x as u8));
            }
        }
    });
}

/// 尝试经陷阱、panic 或破坏控制流/内存的路径终止当前进程；正常情况下不返回。
#[inline(always)]
pub(crate) fn crash(x: u64) {
    let fnc = [trap, panic, run_unknown, wipe];
    let mut y = const_random!();

    for i in 0..black_box(x | u32::MAX as u64) {
        y ^= i.saturating_add(x).wrapping_mul(x | 1).wrapping_add(y);
        y ^= fnc[y as usize % fnc.len()] as usize as u64;
        y ^= i.saturating_add(x).wrapping_mul(x | 1).wrapping_add(y);
        black_box(fnc[y as usize % fnc.len()])(y);
    }
}
