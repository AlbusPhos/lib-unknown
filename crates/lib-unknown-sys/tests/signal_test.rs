// SPDX-License-Identifier: MPL-2.0

//! `os::unix::signal` 低层信号封装测试。
//!
//! 通过动态编译的小进程验证真实 `SIGILL` 捕获与 `ucontext_t` 修改后恢复执行；
//! 另验证 `sigaltstack` 设置/查询/恢复。覆盖 Linux/Android 的
//! x86_64/aarch64/riscv64/loongarch64 与 macOS 的 x86_64/aarch64。

#![cfg(all(
    feature = "sys-unix",
    any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]

use std::time::Duration;

use lib_unknown_compiletest::{BatchRunner, RunnerResult, Task};

fn sys_deps() -> String {
    format!(
        r#"lib-unknown-sys = {{ path = {:?}, default-features = false, features = ["sys-unix"] }}"#,
        env!("CARGO_MANIFEST_DIR")
    )
}

fn test_target_triple() -> Option<&'static str> {
    if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu"
    )) {
        Some("x86_64-unknown-linux-gnu")
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "musl"
    )) {
        Some("x86_64-unknown-linux-musl")
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_env = "gnu"
    )) {
        Some("aarch64-unknown-linux-gnu")
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_env = "musl"
    )) {
        Some("aarch64-unknown-linux-musl")
    } else if cfg!(all(target_os = "linux", target_arch = "riscv64")) {
        Some("riscv64gc-unknown-linux-gnu")
    } else if cfg!(all(target_os = "linux", target_arch = "loongarch64")) {
        Some("loongarch64-unknown-linux-gnu")
    } else if cfg!(all(target_os = "android", target_arch = "x86_64")) {
        Some("x86_64-linux-android")
    } else if cfg!(all(target_os = "android", target_arch = "aarch64")) {
        Some("aarch64-linux-android")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("x86_64-apple-darwin")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else {
        None
    }
}

fn assert_ok(tag: &str, result: &RunnerResult) {
    assert!(
        result.ok && result.system_err.is_none(),
        "任务 {tag} 失败：{result}"
    );
}

#[test]
fn sigill_handler_skips_illegal_instruction_and_resumes() {
    let code = r#"
use std::sync::atomic::{AtomicUsize, Ordering};
use core::ffi::{c_int, c_void};

use lib_unknown_sys::os::unix::signal::{
    self, SigAction, SigInfo, SigSet, StackT, UContext, consts,
};

static HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn on_ill(_sig: c_int, info: *mut SigInfo, ctx: *mut UContext) {
    HITS.fetch_add(1, Ordering::Relaxed);
    unsafe {
        let info = &*info;
        if info.si_signo != consts::SIGILL {
            return;
        }
        let ctx = &mut *ctx;
        #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "x86_64"))]
        {
            ctx.uc_mcontext.gregs[consts::REG_RIP] += 2;
        }
        #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "aarch64"))]
        {
            ctx.uc_mcontext.pc += 4;
        }
        #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "riscv64"))]
        {
            ctx.uc_mcontext.gregs[consts::REG_PC] += 4;
        }
        #[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "loongarch64"))]
        {
            ctx.uc_mcontext.pc += 4;
        }
        #[cfg(target_os = "macos")]
        {
            let mc = &mut *ctx.uc_mcontext;
            #[cfg(target_arch = "x86_64")]
            { mc.rip += 2; }
            #[cfg(target_arch = "aarch64")]
            { mc.pc += 4; }
        }
    }
}

#[repr(align(16))]
struct AltStack([u8; 65536]);
static mut ALT_STACK: AltStack = AltStack([0; 65536]);

fn main() {
    // 备用栈设置、查询与恢复。
    let mut new_stack = StackT::new(
        unsafe { core::ptr::addr_of_mut!(ALT_STACK.0) as *mut u8 as *mut c_void },
        65536,
        0,
    );
    let mut old_stack = StackT::new(core::ptr::null_mut(), 0, 0);
    unsafe {
        signal::sigaltstack(Some(&new_stack), Some(&mut old_stack)).unwrap();
        let mut current = StackT::new(core::ptr::null_mut(), 0, 0);
        signal::sigaltstack(None, Some(&mut current)).unwrap();
        assert_eq!(current.ss_size, 65536);
        assert_eq!(current.ss_sp as usize, new_stack.ss_sp as usize);
        signal::sigaltstack(Some(&old_stack), None).unwrap();
    }
    let _ = &mut new_stack;

    // 安装 SIGILL 处理器。
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let flags = consts::SA_SIGINFO | consts::SA_RESTORER;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "riscv64", target_arch = "loongarch64")
    ))]
    let flags = consts::SA_SIGINFO;
    #[cfg(target_os = "macos")]
    let flags = consts::SA_SIGINFO;

    let mut action = SigAction::new(on_ill as *const () as usize, flags);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        action.restorer = signal::restorer_addr();
    }
    action.mask = SigSet::new(0);

    let mut old = SigAction::default();
    unsafe {
        signal::sigaction(consts::SIGILL, Some(&action), Some(&mut old)).unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2");
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("udf #0");
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        // 32 位全零编码为 RISC-V 规定的非法指令，长度为 4 字节。
        core::arch::asm!(".word 0");
    }
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        // 0x0000_0000 不对应任何 LoongArch 合法指令，长度为 4 字节。
        core::arch::asm!(".word 0");
    }

    assert_eq!(HITS.load(Ordering::Relaxed), 1);

    // 恢复旧动作，避免影响后续运行时。
    unsafe {
        signal::sigaction(consts::SIGILL, Some(&old), None).unwrap();
    }
    let _ = &mut old;

    println!("signal-ok");
}
"#;

    let mut task = Task::new("signal_sigill", code).with_deps(sys_deps());
    if let Some(triple) = test_target_triple() {
        task = task.with_cargo_config(format!("[build]\ntarget = \"{triple}\""));
    }

    let results = BatchRunner::new()
        .timeout(Duration::from_secs(600))
        .run([task]);

    assert_eq!(results.len(), 1);
    let (tag, result) = &results[0];
    assert_ok(tag, result);
    assert_eq!(result.stdout.trim_end(), "signal-ok", "{result}");
    assert_eq!(result.exit_code, 0, "{result}");
}
