// SPDX-License-Identifier: MPL-2.0

//! `os::unix::module` 动态加载封装测试。
//!
//! 覆盖 `dlopen` / `dlsym` / `dlclose` 的零导入实现、主程序句柄与系统库加载、
//! 符号解析及失败路径。

#![cfg(all(
    feature = "sys-unix",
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

use core::ffi::CStr;
use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::unix::module::{
    DlHandle, RTLD_GLOBAL, RTLD_LAZY, RTLD_LOCAL, RTLD_NODELETE, RTLD_NOLOAD, RTLD_NOW, dlclose,
    dlopen, dlsym,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
fn system_library() -> &'static CStr {
    #[cfg(target_os = "android")]
    {
        c"libc.so"
    }
    #[cfg(not(target_os = "android"))]
    {
        c"libc.so.6"
    }
}

#[cfg(target_os = "macos")]
fn system_library() -> &'static CStr {
    c"/usr/lib/libSystem.B.dylib"
}

#[test]
fn dlopen_main_program_and_resolve_symbols() {
    let handle = dlopen(None, RTLD_NOW).expect("dlopen(NULL) should return main program handle");
    assert!(!handle.is_null());
    assert_eq!(DlHandle::from_raw(handle.as_raw()), handle);

    let getpid = dlsym(handle, c"getpid").expect("getpid should resolve in main program");
    assert!(!getpid.is_null());

    assert!(dlsym(handle, c"lib_unknown_definitely_missing_symbol_xyz").is_none());
    assert!(DlHandle::from_raw(core::ptr::null_mut()).is_null());
    let _ = (
        RTLD_LAZY,
        RTLD_GLOBAL,
        RTLD_LOCAL,
        RTLD_NODELETE,
        RTLD_NOLOAD,
    );
}

#[test]
fn dlopen_system_library_resolve_call_and_close() {
    let handle =
        dlopen(Some(system_library()), RTLD_NOW | RTLD_LOCAL).expect("system library should load");
    assert!(!handle.is_null());

    let getpid = dlsym(handle, c"getpid").expect("getpid should resolve in system library");
    assert!(!getpid.is_null());
    // SAFETY: 解析自系统库的 `getpid` 签名为 `pid_t (*)(void)`，返回当前进程 ID。
    let getpid_fn: unsafe extern "C" fn() -> i32 =
        unsafe { core::mem::transmute::<*mut core::ffi::c_void, _>(getpid) };
    // SAFETY: 上述函数签名与 libc `getpid` 一致，无参数且无前置条件。
    assert!(unsafe { getpid_fn() } > 0);

    assert!(dlsym(handle, c"lib_unknown_definitely_missing_symbol_xyz").is_none());
    dlclose(handle).expect("dlclose should release handle");
}

#[test]
fn dlopen_missing_library_reports_loader_error() {
    let err = dlopen(
        Some(c"/lib-unknown/definitely/missing/libunknown_missing_module.so"),
        RTLD_NOW,
    )
    .expect_err("missing library must fail");
    assert_eq!(err.err_type(), ErrType::Other);
    assert!(err.context().is_some());
}
