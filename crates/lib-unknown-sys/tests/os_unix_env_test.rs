// SPDX-License-Identifier: MPL-2.0

//! `os::unix::env` 底层环境变量修改封装测试。

#![cfg(all(
    feature = "sys-env",
    any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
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

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::unix::env::{setenv, unsetenv};
use std::ffi::CString;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn setenv_overwrite_and_unsetenv_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_OS_UNIX_ENV_{}", std::process::id());
    let key_c = CString::new(key.as_str()).unwrap();

    // SAFETY: `ENV_LOCK` 串行化本进程所有环境读写。
    unsafe {
        setenv(&key_c, c"first", true).unwrap();
    }
    assert_eq!(std::env::var(&key).unwrap(), "first");

    // overwrite = false 不覆盖已有值。
    // SAFETY: 同上。
    unsafe {
        setenv(&key_c, c"ignored", false).unwrap();
    }
    assert_eq!(std::env::var(&key).unwrap(), "first");

    // overwrite = true 覆盖已有值。
    // SAFETY: 同上。
    unsafe {
        setenv(&key_c, c"second", true).unwrap();
    }
    assert_eq!(std::env::var(&key).unwrap(), "second");

    // SAFETY: 同上，删除测试变量。
    unsafe {
        unsetenv(&key_c).unwrap();
    }
    assert!(std::env::var(&key).is_err());

    // 删除不存在的变量是幂等的。
    // SAFETY: 同上。
    unsafe {
        unsetenv(&key_c).unwrap();
    }
}

#[test]
fn setenv_and_unsetenv_reject_empty_name() {
    // SAFETY: 空名称在调用 libc 前即返回，不修改环境。
    let err = unsafe { setenv(c"", c"value", true) }.unwrap_err();
    assert_eq!(err.err_type(), ErrType::InvalidArg);

    // SAFETY: 同上。
    let err = unsafe { unsetenv(c"") }.unwrap_err();
    assert_eq!(err.err_type(), ErrType::InvalidArg);
}
