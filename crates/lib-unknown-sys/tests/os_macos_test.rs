// SPDX-License-Identifier: MPL-2.0

//! `os::macos` 高层封装测试（macOS）。
//!
//! 在真实 macOS 进程内验证 `sysctl` / `sysctlbyname`、Mach `task_info` 与
//! VM 错误路径、`csops` 代码签名查询以及 dyld 镜像枚举封装。

#![cfg(all(target_os = "macos", feature = "sys-unix"))]

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::macos::{dyld, mach, mach_exc, process, sysctl};
use lib_unknown_sys::os::unix::process::getpid;

const CS_OPS_STATUS: u32 = 0;
const MACH_TASK_BASIC_INFO: i32 = 20;
const MACH_TASK_BASIC_INFO_COUNT: usize = 12;

#[test]
fn sysctlbyname_reads_cpu_count_and_os_type() {
    let mut ncpu = [0u8; 8];
    let len = sysctl::sysctlbyname(c"hw.ncpu", Some(&mut ncpu), None)
        .expect("sysctlbyname(hw.ncpu) should succeed");
    assert!(len >= 4, "hw.ncpu length: {len}");
    let count = u32::from_le_bytes([ncpu[0], ncpu[1], ncpu[2], ncpu[3]]);
    assert!(count > 0, "hw.ncpu must be positive: {count}");

    let mut os_type = [0u8; 64];
    let len = sysctl::sysctlbyname(c"kern.ostype", Some(&mut os_type), None)
        .expect("sysctlbyname(kern.ostype) should succeed");
    assert!(len > 0 && len <= os_type.len(), "kern.ostype length: {len}");
    assert!(
        os_type[..len]
            .windows(b"Darwin".len())
            .any(|window| window == b"Darwin"),
        "kern.ostype did not contain Darwin"
    );
}

#[test]
fn sysctlbyname_size_query_without_buffer() {
    let needed =
        sysctl::sysctlbyname(c"kern.ostype", None, None).expect("size query should succeed");
    assert!(needed > 1, "kern.ostype size: {needed}");
}

#[test]
fn sysctl_reads_os_type_by_mib() {
    const CTL_KERN: i32 = 1;
    const KERN_OSTYPE: i32 = 1;

    let mut os_type = [0u8; 64];
    let len = sysctl::sysctl(&[CTL_KERN, KERN_OSTYPE], Some(&mut os_type), None)
        .expect("sysctl(CTL_KERN, KERN_OSTYPE) should succeed");
    assert!(
        len > 0 && len <= os_type.len(),
        "sysctl kern.ostype length: {len}"
    );
    assert!(
        os_type[..len].starts_with(b"Darwin"),
        "sysctl kern.ostype did not start with Darwin"
    );

    let err = sysctl::sysctl(&[], None, None).expect_err("empty mib must fail");
    assert_eq!(err.err_type(), ErrType::InvalidArg);
}

#[test]
fn mach_task_info_basic_smoke() {
    let task = mach_exc::mach_task_self();
    let mut info = [0u32; MACH_TASK_BASIC_INFO_COUNT];
    let count = mach::task_info(task, MACH_TASK_BASIC_INFO, &mut info)
        .expect("task_info(MACH_TASK_BASIC_INFO) should succeed");
    assert!(
        count > 0 && count <= MACH_TASK_BASIC_INFO_COUNT,
        "unexpected task_info count: {count}"
    );
}

#[test]
fn mach_vm_error_paths_resolve_and_report_kern_return() {
    let task = mach_exc::mach_task_self();
    let mut address = 0u64;
    let mut size = 0u64;
    let mut info = [0u32; 16];
    // SAFETY: 传入当前任务端口与有效栈上缓冲区；故意使用非法 flavor 让内核
    // 返回错误，不修改进程映射。
    let err =
        unsafe { mach::mach_vm_region(task, &mut address, &mut size, i32::MAX, &mut info, None) }
            .expect_err("invalid mach_vm_region flavor must fail");
    assert!(
        matches!(err.err_type(), ErrType::SysCallRet(_)),
        "unexpected mach_vm_region error: {:?}",
        err.err_type()
    );

    // SAFETY: 传入当前任务端口与页 0 上未映射的 4 KiB 区间；只探测错误路径，
    // 不修改任何有效映射。
    let err = unsafe { mach::mach_vm_protect(task, 0, 4096, false, 0) }
        .expect_err("protecting the unmapped zero page must fail");
    assert!(
        matches!(err.err_type(), ErrType::SysCallRet(_)),
        "unexpected mach_vm_protect error: {:?}",
        err.err_type()
    );
}

#[test]
fn csops_status_query_and_invalid_op() {
    let mut status = [0u8; 4];
    process::csops(getpid(), CS_OPS_STATUS, &mut status)
        .expect("csops(CS_OPS_STATUS) should succeed");

    let mut scratch = [0u8; 4];
    let err = process::csops(getpid(), u32::MAX, &mut scratch)
        .expect_err("unknown csops operation must fail");
    assert!(
        matches!(err.err_type(), ErrType::SysCallRet(_)),
        "unexpected csops error: {:?}",
        err.err_type()
    );
}

#[test]
fn dyld_enumerates_loaded_images() {
    let count = dyld::image_count().expect("dyld image count should resolve");
    assert!(count > 0, "dyld must report at least the main executable");

    let header = dyld::image_header(0).expect("image 0 header should resolve");
    assert!(!header.is_null());

    let name = dyld::image_name(0).expect("image 0 name should resolve");
    assert!(!name.to_bytes().is_empty());

    assert!(dyld::image_header(usize::MAX).is_none());
    assert!(dyld::image_name(usize::MAX).is_none());
}
