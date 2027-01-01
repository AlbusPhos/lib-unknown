// SPDX-License-Identifier: MPL-2.0

//! `os::win::env` 底层环境变量修改封装测试。

#![cfg(all(windows, feature = "sys-env"))]

use lib_unknown_sys::os::win::env::{remove_var, set_var};
use lib_unknown_sys::os::win::path::WideStr;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn encode(text: &str) -> Vec<u16> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units
}

#[test]
fn set_var_and_remove_var_roundtrip() {
    let _guard = env_guard();
    let key = format!("LIB_UNKNOWN_OS_WIN_ENV_{}", std::process::id());
    let name_units = encode(&key);
    let value_units = encode("first");
    let name = WideStr::from_slice_with_nul(&name_units).unwrap();
    let value = WideStr::from_slice_with_nul(&value_units).unwrap();

    set_var(name, Some(value)).unwrap();
    assert_eq!(std::env::var(&key).unwrap(), "first");

    let value2_units = encode("second");
    let value2 = WideStr::from_slice_with_nul(&value2_units).unwrap();
    set_var(name, Some(value2)).unwrap();
    assert_eq!(std::env::var(&key).unwrap(), "second");

    set_var(name, None).unwrap();
    assert!(std::env::var(&key).is_err());

    // 删除不存在的变量是幂等的。
    remove_var(name).unwrap();
}

#[test]
fn set_var_rejects_empty_name() {
    let value_units = encode("value");
    let value = WideStr::from_slice_with_nul(&value_units).unwrap();
    let empty_units = [0u16];
    let empty = WideStr::from_slice_with_nul(&empty_units).unwrap();
    assert!(set_var(empty, Some(value)).is_err());
    assert!(remove_var(empty).is_err());
}
