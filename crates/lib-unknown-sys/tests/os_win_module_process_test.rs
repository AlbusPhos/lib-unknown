// SPDX-License-Identifier: MPL-2.0

//! `os::win::module` 与 `os::win::process` 封装测试（仅 Windows）。

#![cfg(all(windows, feature = "sys-win"))]

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::win::handle::{self, Handle};
use lib_unknown_sys::os::win::module;
use lib_unknown_sys::os::win::path::WideStr;
use lib_unknown_sys::os::win::process;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

fn wide(text: &str) -> Vec<u16> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units
}

#[test]
fn current_process_and_thread_ids_are_nonzero() {
    assert_ne!(process::get_current_process_id(), 0);
    assert_ne!(process::get_current_thread_id(), 0);

    let process_handle = process::get_current_process();
    let thread_handle = process::get_current_thread();
    assert!(!process_handle.is_null());
    assert!(!thread_handle.is_null());
    assert_ne!(process_handle, thread_handle);
}

#[test]
fn set_and_get_last_error_roundtrip() {
    let original = handle::last_error().expect("GetLastError must resolve");
    handle::set_last_error(0x1234_5678).expect("SetLastError must resolve");
    assert_eq!(
        handle::last_error().expect("GetLastError must resolve"),
        0x1234_5678
    );
    handle::set_last_error(original).expect("SetLastError must resolve");
}

#[test]
fn open_process_self_and_invalid_pid() {
    let pid = process::get_current_process_id();
    assert_ne!(pid, 0);

    let opened = process::open_process(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
        .expect("OpenProcess on current process must succeed");
    assert!(!opened.is_null());
    handle::close(opened).expect("CloseHandle on OpenProcess handle must succeed");

    let err = process::open_process(PROCESS_QUERY_LIMITED_INFORMATION, false, u32::MAX)
        .expect_err("OpenProcess with invalid pid must fail");
    assert!(matches!(err.err_type(), ErrType::SysCallRet(_)));
}

#[test]
fn wait_for_single_object_timeout_and_invalid_handle() {
    let status = process::wait_for_single_object(process::get_current_process(), 0)
        .expect("WaitForSingleObject on current process pseudo handle");
    assert_eq!(status, process::WAIT_TIMEOUT);

    let invalid = Handle::from_raw(core::ptr::null_mut());
    let err = process::wait_for_single_object(invalid, 0)
        .expect_err("WaitForSingleObject on NULL handle must fail");
    assert!(matches!(err.err_type(), ErrType::SysCallRet(_)));
}

#[test]
fn terminate_process_rejects_null_handle() {
    let invalid = Handle::from_raw(core::ptr::null_mut());
    let err = process::terminate_process(invalid, 0)
        .expect_err("TerminateProcess on NULL handle must fail");
    assert!(matches!(err.err_type(), ErrType::SysCallRet(_)));
}

#[test]
fn system_directory_path_and_small_buffer() {
    let mut buf = [0u16; 1024];
    let len = module::get_system_directory_w(&mut buf).expect("GetSystemDirectoryW must succeed");
    assert!(len > 0 && len < buf.len());
    assert_eq!(buf[len], 0, "system directory must be NUL terminated");
    let path = String::from_utf16(&buf[..len]).expect("system directory must be valid UTF-16");
    assert!(
        path.to_ascii_lowercase().contains("\\windows\\"),
        "unexpected system directory: {path}"
    );

    let mut tiny = [0u16; 4];
    let err = module::get_system_directory_w(&mut tiny)
        .expect_err("GetSystemDirectoryW with tiny buffer must fail");
    assert!(matches!(
        err.err_type(),
        ErrType::BufferTooSmall { available: 4, .. }
    ));
}

#[test]
fn module_handle_and_proc_address() {
    let kernel32_units = wide("kernel32.dll");
    let kernel32_name = WideStr::from_slice_with_nul(&kernel32_units).unwrap();
    let kernel32 =
        module::get_module_handle_w(kernel32_name).expect("kernel32.dll must already be loaded");
    assert!(!kernel32.is_null());

    let proc = module::get_proc_address(kernel32, c"GetCurrentProcessId")
        .expect("kernel32!GetCurrentProcessId must resolve");
    assert!(!proc.is_null());
    assert!(module::get_proc_address(kernel32, c"LibUnknownDefinitelyMissingExport").is_none());

    let missing_units = wide("lib-unknown-definitely-missing-module.dll");
    let missing_name = WideStr::from_slice_with_nul(&missing_units).unwrap();
    assert!(module::get_module_handle_w(missing_name).is_none());
}

#[test]
fn load_library_w_and_free() {
    let kernel32_units = wide("kernel32.dll");
    let kernel32_name = WideStr::from_slice_with_nul(&kernel32_units).unwrap();
    let loaded =
        module::load_library_w(kernel32_name).expect("LoadLibraryW(kernel32.dll) must succeed");
    assert!(!loaded.is_null());
    module::free_library(loaded).expect("FreeLibrary must succeed");

    let missing_units = wide("lib-unknown-definitely-missing-module.dll");
    let missing_name = WideStr::from_slice_with_nul(&missing_units).unwrap();
    let err = module::load_library_w(missing_name).expect_err("missing DLL must fail");
    assert!(matches!(err.err_type(), ErrType::SysCallRet(_)));
}

#[test]
fn load_library_ex_w_and_free() {
    let kernel32_units = wide("kernel32.dll");
    let kernel32_name = WideStr::from_slice_with_nul(&kernel32_units).unwrap();
    let loaded = module::load_library_ex_w(kernel32_name, module::LOAD_LIBRARY_SEARCH_SYSTEM32)
        .expect("LoadLibraryExW(kernel32.dll) must succeed");
    assert!(!loaded.is_null());
    module::free_library(loaded).expect("FreeLibrary must succeed");
}
