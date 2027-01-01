// SPDX-License-Identifier: MPL-2.0

//! `os::win::veh` 低层 VEH 封装测试（Windows x86_64 / x86 / aarch64）。
//!
//! 通过动态编译的小进程验证真实非法指令异常经 VEH 回调后修改上下文继续执行；
//! 临时工程显式指定当前测试目标三元组，避免在 32 位目标测试中按宿主机默认
//! 目标构建片段。

#![cfg(all(
    feature = "sys-win",
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]

use std::time::Duration;

use lib_unknown_compiletest::{BatchRunner, RunnerResult, Task};

fn sys_deps() -> String {
    format!(
        r#"lib-unknown-sys = {{ path = {:?}, default-features = false, features = ["sys-win"] }}"#,
        env!("CARGO_MANIFEST_DIR")
    )
}

fn test_target_triple() -> Option<&'static str> {
    if cfg!(all(
        target_os = "windows",
        target_arch = "x86_64",
        target_env = "msvc"
    )) {
        Some("x86_64-pc-windows-msvc")
    } else if cfg!(all(
        target_os = "windows",
        target_arch = "x86_64",
        target_env = "gnu"
    )) {
        Some("x86_64-pc-windows-gnu")
    } else if cfg!(all(
        target_os = "windows",
        target_arch = "x86",
        target_env = "msvc"
    )) {
        Some("i686-pc-windows-msvc")
    } else if cfg!(all(
        target_os = "windows",
        target_arch = "x86",
        target_env = "gnu"
    )) {
        Some("i686-pc-windows-gnu")
    } else if cfg!(all(
        target_os = "windows",
        target_arch = "aarch64",
        target_env = "msvc"
    )) {
        Some("aarch64-pc-windows-msvc")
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
fn veh_handler_skips_udf_and_resumes() {
    let code = r#"
use std::sync::atomic::{AtomicUsize, Ordering};

use lib_unknown_sys::os::win::veh::{
    self, ExceptionPointers, consts,
};

static HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn handler(points: *mut ExceptionPointers) -> i32 {
    unsafe {
        let points = &*points;
        let record = &*points.exception_record;
        if record.exception_code != consts::EXCEPTION_ILLEGAL_INSTRUCTION {
            return consts::EXCEPTION_CONTINUE_SEARCH;
        }
        let context = &mut *points.context_record;
        #[cfg(target_arch = "x86_64")]
        {
            context.rip += 2;
        }
        #[cfg(target_arch = "x86")]
        {
            context.eip += 2;
        }
        #[cfg(target_arch = "aarch64")]
        {
            context.pc += 4;
        }
        HITS.fetch_add(1, Ordering::Relaxed);
        consts::EXCEPTION_CONTINUE_EXECUTION
    }
}

fn main() {
    let handle = unsafe {
        veh::add_vectored_exception_handler(true, handler).unwrap()
    };

    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2");
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!("ud2");
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("udf #0");
    }

    assert_eq!(HITS.load(Ordering::Relaxed), 1);

    unsafe {
        veh::remove_vectored_exception_handler(handle).unwrap();
    }

    println!("veh-ok");
}
"#;

    let mut task = Task::new("veh_ud2", code).with_deps(sys_deps());
    if let Some(triple) = test_target_triple() {
        task = task.with_cargo_config(format!("[build]\ntarget = \"{triple}\""));
    }

    let results = BatchRunner::new()
        .timeout(Duration::from_secs(600))
        .run([task]);

    assert_eq!(results.len(), 1);
    let (tag, result) = &results[0];
    assert_ok(tag, result);
    assert_eq!(result.stdout.trim_end(), "veh-ok", "{result}");
    assert_eq!(result.exit_code, 0, "{result}");
}
