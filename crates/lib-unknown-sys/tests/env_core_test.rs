// SPDX-License-Identifier: MPL-2.0

//! `env` 零分配核心接口测试（不要求启用 `alloc` 特性）。

#![cfg(all(feature = "sys-env", any(unix, windows)))]

use core::ops::ControlFlow;
use lib_unknown_sys::env;
use std::sync::{Mutex, MutexGuard};

/// 与环境相关的测试必须串行，避免与 `std::env` 读写的并发数据竞争。
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn core_args_match_std() {
    let mut args = Vec::new();
    env::for_each_arg(|arg| {
        args.push(arg.to_owned());
        ControlFlow::Continue(())
    })
    .unwrap();
    let std_args: Vec<String> = std::env::args().collect();
    assert_eq!(args, std_args);
    assert!(!args.is_empty());

    // 使用调用方缓冲的版本也应得到一致结果。
    let mut scratch = [0u8; 4096];
    let mut args2 = Vec::new();
    env::for_each_arg_with_scratch(&mut scratch, |arg| {
        args2.push(arg.to_owned());
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(args2, std_args);
}

#[test]
fn core_args_break_stops_early() {
    let mut seen = 0usize;
    env::for_each_arg(|_| {
        seen += 1;
        ControlFlow::Break(())
    })
    .unwrap();
    assert_eq!(seen, 1);
}

#[test]
fn core_var_and_vars_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_CORE_{}", std::process::id());
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        std::env::set_var(&key, "value-core");
    }

    let via_with = env::with_var(&key, |value| value.to_owned())
        .unwrap()
        .unwrap();
    assert_eq!(via_with, "value-core");

    let mut scratch = [0u8; 128];
    let via_scratch = env::with_var_with_scratch(&key, &mut scratch, |value| value.to_owned())
        .unwrap()
        .unwrap();
    assert_eq!(via_scratch, "value-core");

    let mut buffer = [0u8; 128];
    let via_into = env::var_into(&key, &mut buffer)
        .unwrap()
        .unwrap()
        .to_owned();
    assert_eq!(via_into, "value-core");

    let mut entries = Vec::new();
    env::for_each_var(|name, value| {
        entries.push((name.to_owned(), value.to_owned()));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert!(
        entries
            .iter()
            .any(|(name, value)| name == &key && value == "value-core")
    );

    // Windows 会按环境块中的每个条目转码，值长度取决于宿主环境（CI 的 PATH
    // 等可能远超 128 字节），因此遍历全部变量时使用足够大的调用方缓冲。
    let mut env_scratch = vec![0u8; 65536];
    let mut entries = Vec::new();
    env::for_each_var_with_scratch(&mut env_scratch, |name, value| {
        entries.push((name.to_owned(), value.to_owned()));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert!(
        entries
            .iter()
            .any(|(name, value)| name == &key && value == "value-core")
    );

    assert_eq!(
        env::with_var(&key, |value| value.to_owned())
            .unwrap()
            .as_deref(),
        Some("value-core")
    );
    assert_eq!(
        env::var_into("LIB_UNKNOWN_ENV_CORE_MISSING_XYZ", &mut buffer).unwrap(),
        None
    );
    assert_eq!(env::var_into("", &mut buffer).unwrap(), None);

    // SAFETY: 同上，测试结束后清理变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn core_var_long_value_and_small_buffers() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_CORE_LONG_{}", std::process::id());
    let value = "x".repeat(5000);
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        std::env::set_var(&key, &value);
    }

    // 小缓冲返回容量不足错误。
    let mut small = [0u8; 8];
    let error = env::var_into(&key, &mut small).unwrap_err();
    assert_eq!(
        error.kind(),
        lib_unknown_sys::io::ErrorKind::ArgumentListTooLong
    );

    // 调用方提供足够大的缓冲即可读取任意长度值。
    let mut large = vec![0u8; 8192];
    let read = env::var_into(&key, &mut large).unwrap().unwrap().to_owned();
    assert_eq!(read, value);

    // 使用调用方 scratch 的回调版本同样不受默认栈缓冲上限影响。
    let mut scratch = vec![0u8; 8192];
    let read = env::with_var_with_scratch(&key, &mut scratch, |text| text.to_owned())
        .unwrap()
        .unwrap();
    assert_eq!(read, value);

    // SAFETY: 同上，测试结束后清理变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn core_var_rejects_nul_name_and_empty_value() {
    assert_eq!(
        env::var_into("A\0B", &mut [0u8; 8]).unwrap_err().kind(),
        lib_unknown_sys::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        env::with_var("A\0B", |_| ()).unwrap_err().kind(),
        lib_unknown_sys::io::ErrorKind::InvalidInput
    );

    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_CORE_EMPTY_{}", std::process::id());
    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        std::env::set_var(&key, "");
    }
    let mut buffer = [0u8; 8];
    assert_eq!(env::var_into(&key, &mut buffer).unwrap(), Some(""));
    // SAFETY: 同上，测试结束后清理变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn core_set_var_bounded_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_ENV_CORE_WRITE_{}", std::process::id());

    // SAFETY: 变量名带进程号且由 `ENV_LOCK` 串行化所有环境访问。
    unsafe {
        env::set_var_bounded::<128>(&key, "first").unwrap();
    }
    assert_eq!(std::env::var(&key).unwrap(), "first");
    assert_eq!(
        env::with_var(&key, |value| value.to_owned())
            .unwrap()
            .as_deref(),
        Some("first")
    );

    // 容量不足（需容纳结尾 NUL）。
    // SAFETY: 容量不足在编码阶段即返回，不会修改环境。
    let error = unsafe { env::set_var_bounded::<3>("ABC", "1") }.unwrap_err();
    assert_eq!(
        error.kind(),
        lib_unknown_sys::io::ErrorKind::ArgumentListTooLong
    );
    // SAFETY: 容量不足在编码阶段即返回，不会修改环境。
    let error = unsafe { env::remove_var_bounded::<3>("ABC") }.unwrap_err();
    assert_eq!(
        error.kind(),
        lib_unknown_sys::io::ErrorKind::ArgumentListTooLong
    );

    // SAFETY: 同上，测试结束后删除变量。
    unsafe {
        env::remove_var_bounded::<128>(&key).unwrap();
    }
    assert!(std::env::var(&key).is_err());
}

#[test]
fn core_set_var_bounded_rejects_invalid_input() {
    let cases = [
        ("", "value"),
        ("A\0B", "value"),
        ("A=B", "value"),
        ("NAME", "A\0B"),
    ];
    for (name, value) in cases {
        // SAFETY: 非法输入在校验阶段即返回，不会修改环境。
        let error = unsafe { env::set_var_bounded::<64>(name, value) }.unwrap_err();
        assert_eq!(
            error.kind(),
            lib_unknown_sys::io::ErrorKind::InvalidInput,
            "set_var_bounded({name:?}, {value:?})"
        );
    }
    for name in ["", "A\0B", "A=B"] {
        // SAFETY: 非法名称在校验阶段即返回，不会修改环境。
        let error = unsafe { env::remove_var_bounded::<64>(name) }.unwrap_err();
        assert_eq!(error.kind(), lib_unknown_sys::io::ErrorKind::InvalidInput);
    }
}
