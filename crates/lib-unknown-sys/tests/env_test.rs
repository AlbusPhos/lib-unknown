// SPDX-License-Identifier: MPL-2.0

//! `env` 高层模块测试：命令行参数与环境变量。

#![cfg(all(feature = "sys-env", feature = "alloc", any(unix, windows)))]

use lib_unknown_sys::env;
use std::sync::{Mutex, MutexGuard};

/// `std::env::set_var` / `remove_var` 不是线程安全的；本文件的变量测试必须串行，
/// 同时避免与 `env::vars()` 的 environ 遍历并发。
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn args_match_std() {
    let args = env::args().unwrap();
    let std_args: Vec<String> = std::env::args().collect();
    assert_eq!(args, std_args);
    assert!(!args.is_empty());
}

#[test]
fn var_vars_and_missing_entry() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_TEST_{}", std::process::id());
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化写入与读取。
    unsafe {
        std::env::set_var(&key, "value-123");
    }

    assert_eq!(env::var(&key).unwrap().as_deref(), Some("value-123"));
    assert_eq!(
        env::var("LIB_UNKNOWN_ENV_DEFINITELY_MISSING_XYZ").unwrap(),
        None
    );

    let vars = env::vars().unwrap();
    assert!(
        vars.iter()
            .any(|(name, value)| name == &key && value == "value-123")
    );

    // SAFETY: 同上，测试完成后移除本测试独有的变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn empty_value_is_supported() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_EMPTY_{}", std::process::id());
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化写入与读取。
    unsafe {
        std::env::set_var(&key, "");
    }

    assert_eq!(env::var(&key).unwrap().as_deref(), Some(""));
    let vars = env::vars().unwrap();
    assert!(
        vars.iter()
            .any(|(name, value)| name == &key && value.is_empty())
    );
    assert_eq!(env::var("").unwrap(), None);

    // SAFETY: 同上，测试完成后移除本测试独有的变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn long_unicode_value_with_equals_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_LONG_{}", std::process::id());
    let value = format!("漢字=part2={}", "x".repeat(5000));
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化写入与读取。
    unsafe {
        std::env::set_var(&key, &value);
    }

    assert_eq!(env::var(&key).unwrap().as_deref(), Some(value.as_str()));
    let vars = env::vars().unwrap();
    assert!(
        vars.iter()
            .any(|(name, stored)| name == &key && stored == &value)
    );

    // SAFETY: 同上，测试完成后移除本测试独有的变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn invalid_names_are_rejected() {
    let result = env::var("A\0B");
    assert_eq!(
        result.unwrap_err().kind(),
        lib_unknown_sys::io::ErrorKind::InvalidInput
    );
}

#[test]
fn set_var_remove_var_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_WRITE_{}", std::process::id());
    assert_eq!(std::env::var(&key).ok(), None);

    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        env::set_var(&key, "first").unwrap();
    }
    assert_eq!(env::var(&key).unwrap().as_deref(), Some("first"));
    assert_eq!(std::env::var(&key).unwrap(), "first");

    // SAFETY: 同上，覆盖已有值。
    unsafe {
        env::set_var(&key, "second").unwrap();
    }
    assert_eq!(env::var(&key).unwrap().as_deref(), Some("second"));

    // SAFETY: 同上，测试完成后删除本测试独有的变量。
    unsafe {
        env::remove_var(&key).unwrap();
    }
    assert_eq!(env::var(&key).unwrap(), None);
    assert!(std::env::var(&key).is_err());

    // SAFETY: 删除不存在的变量是幂等的，且访问仍由 `ENV_LOCK` 串行化。
    unsafe {
        env::remove_var(&key).unwrap();
    }
}

#[test]
fn set_var_empty_value_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_WRITE_EMPTY_{}", std::process::id());
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        env::set_var(&key, "").unwrap();
    }
    assert_eq!(env::var(&key).unwrap().as_deref(), Some(""));
    // SAFETY: 同上，清理测试变量。
    unsafe {
        env::remove_var(&key).unwrap();
    }
}

#[test]
fn set_var_and_remove_var_reject_invalid_input() {
    let _guard = env_guard();
    let cases_set = [
        ("", "value"),
        ("A\0B", "value"),
        ("A=B", "value"),
        ("NAME", "A\0B"),
    ];
    for (name, value) in cases_set {
        // SAFETY: 非法输入在校验阶段即返回，不会访问或修改环境。
        let err = unsafe { env::set_var(name, value) }.unwrap_err();
        assert_eq!(
            err.kind(),
            lib_unknown_sys::io::ErrorKind::InvalidInput,
            "set_var({name:?}, {value:?})"
        );
    }
    for name in ["", "A\0B", "A=B"] {
        // SAFETY: 非法名称在校验阶段即返回，不会修改环境。
        let err = unsafe { env::remove_var(name) }.unwrap_err();
        assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::InvalidInput);
    }
}
