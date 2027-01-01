// SPDX-License-Identifier: MPL-2.0

//! macOS Mach 任务与虚拟机原语。
//!
//! - 低层 Mach trap（`mach_msg2_trap` / `mach_trap0` 等）保留为 crate 内部
//!   入口，供 dyld 镜像枚举与解析层使用；
//! - 公开封装 `task_info`、`mach_vm_region`、`mach_vm_protect` 通过
//!   [`crate::resolve::resolve_now`] 零导入解析 libSystem 导出后调用（libSystem
//!   已在进程内加载，不触发自动加载），不链接 libc。
//!
//! 返回值使用 Mach 的 `kern_return_t` 语义：成功为 `0`（`KERN_SUCCESS`），
//! 失败时把原始 `kern_return_t` 存入 [`ErrType::SysCallRet`]；符号解析失败则为
//! [`ErrType::Other`]。

pub(crate) use crate::syscall::{mach_msg2_trap, mach_trap0, mach_trap2, mach_trap4};

use crate::os::SysResult;
use crate::os::macos::mach_exc::{KernReturn, MachPort};
use crate::resolve::resolve_now;
use core::ffi::c_int;
use lib_unknown_errors::{ErrType, Error};

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

const MODULE: &[u8] = lib_unknown_errors::enc_str!("os::macos::mach");

fn missing(name: &'static str) -> Error {
    Error::new(MODULE, ErrType::Other).with_fmt_context(core::format_args!(
        "failed to resolve libSystem export `{name}`"
    ))
}

fn kern_failure(kr: KernReturn) -> Error {
    Error::new(MODULE, ErrType::SysCallRet(kr as isize))
}

fn invalid_info_count() -> Error {
    Error::new(MODULE, ErrType::InvalidArg).with_fmt_context(core::format_args!(
        "info buffer length exceeds u32::MAX words"
    ))
}

/// 查询任务信息（`task_info`）。
///
/// `info` 按 32 位 `natural_t` 字提供输出缓冲区，其长度作为 `task_info_outCnt`
/// 的输入容量；成功时返回内核写回的实际字数。`flavor` 决定数据布局，例如
/// `MACH_TASK_BASIC_INFO`（20）对应 12 个 32 位字。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Errors
///
/// - `info.len()` 超出 `u32::MAX` 时返回 [`ErrType::InvalidArg`]；
/// - 解析不到 libSystem 的 `task_info` 时返回 [`ErrType::Other`]；
/// - 内核返回非零 `kern_return_t` 时返回 [`ErrType::SysCallRet`]（载荷为原始
///   `kern_return_t`）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::{mach, mach_exc};
///
/// let task = mach_exc::mach_task_self();
/// // MACH_TASK_BASIC_INFO = 20，缓冲区为 12 个 32 位字。
/// let mut info = [0u32; 12];
/// let count = mach::task_info(task, 20, &mut info).expect("task_info");
/// assert!(count <= info.len());
/// ```
#[poly]
pub fn task_info(task: u32, flavor: i32, info: &mut [u32]) -> SysResult<usize> {
    type Fn = unsafe extern "C" fn(u32, i32, *mut c_int, *mut u32) -> KernReturn;
    // SAFETY: 解析到的符号为 libSystem `task_info`，ABI 签名一致。
    let function =
        unsafe { resolve_now::<Fn>(c"task_info") }.ok_or_else(|| missing("task_info"))?;
    let mut count = u32::try_from(info.len()).map_err(|_| invalid_info_count())?;
    // SAFETY: `info` 为有效可写切片，`count` 初值为其 32 位字长度，内核最多写回
    // `count` 个字；`task` 为调用方给出的端口名，非法时内核返回错误。
    let kr = unsafe { function(task, flavor, info.as_mut_ptr().cast::<c_int>(), &mut count) };
    if kr != 0 {
        return Err(kern_failure(kr));
    }
    Ok(count as usize)
}

/// 查询目标任务地址空间中的虚拟内存区域（`mach_vm_region`）。
///
/// `address` 输入查询起始地址、输出区域起始地址；`size` 输出区域大小；
/// `info` 按 32 位 `natural_t` 字提供 `flavor` 对应的输出缓冲区，其长度作为
/// `info_count` 的输入容量；成功时返回内核写回的 `info` 字数。`object_name`
/// 非空时写入区域所属对象的端口名（需要调用方释放引用）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `task` 必须是调用方有权查询的有效任务端口名；
/// - `address`、`size` 与 `info` 必须在调用期间有效，`info` 必须至少能容纳
///   `flavor` 对应的区域信息字数（传入容量不足时内核返回错误）；
/// - `object_name` 为 `Some` 时内核会写入一个端口名，调用方需按 Mach 端口
///   权利规则在不再需要时释放。
///
/// # Errors
///
/// - `info.len()` 超出 `u32::MAX` 时返回 [`ErrType::InvalidArg`]；
/// - 解析不到 libSystem 的 `mach_vm_region` 时返回 [`ErrType::Other`]；
/// - 内核返回非零 `kern_return_t` 时返回 [`ErrType::SysCallRet`]（载荷为原始
///   `kern_return_t`）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::{mach, mach_exc};
///
/// let task = mach_exc::mach_task_self();
/// let mut address = 0u64;
/// let mut size = 0u64;
/// let mut info = [0u32; 16];
/// // SAFETY: 示例仅演示接口；实际调用需传入有效任务端口与映射范围。
/// let _ = unsafe { mach::mach_vm_region(task, &mut address, &mut size, 9, &mut info, None) };
/// ```
#[poly]
pub unsafe fn mach_vm_region(
    task: MachPort,
    address: &mut u64,
    size: &mut u64,
    flavor: i32,
    info: &mut [u32],
    object_name: Option<&mut MachPort>,
) -> SysResult<usize> {
    type Fn = unsafe extern "C" fn(
        MachPort,
        *mut u64,
        *mut u64,
        i32,
        *mut c_int,
        *mut u32,
        *mut MachPort,
    ) -> KernReturn;
    // SAFETY: 解析到的符号为 libSystem `mach_vm_region`，ABI 签名一致。
    let function =
        unsafe { resolve_now::<Fn>(c"mach_vm_region") }.ok_or_else(|| missing("mach_vm_region"))?;
    let mut count = u32::try_from(info.len()).map_err(|_| invalid_info_count())?;
    let object_ptr = object_name.map_or(core::ptr::null_mut(), core::ptr::from_mut);
    // SAFETY: 指针参数来自有效引用与切片，`count` 初值为 `info` 的字长度，内核
    // 最多写回 `count` 个字；`task` 的有效性由调用方保证。
    let kr = unsafe {
        function(
            task,
            core::ptr::from_mut(address),
            core::ptr::from_mut(size),
            flavor,
            info.as_mut_ptr().cast::<c_int>(),
            &mut count,
            object_ptr,
        )
    };
    if kr != 0 {
        return Err(kern_failure(kr));
    }
    Ok(count as usize)
}

/// 设置目标任务虚拟内存区域的保护属性（`mach_vm_protect`）。
///
/// `set_maximum` 为 `true` 时设置最大保护属性，否则设置当前保护属性；
/// `new_protection` 为 `vm_prot_t` 位掩码（如 `VM_PROT_READ` 等）。
///
/// # Feature Requirement
///
/// 需要启用 `"sys-unix"` 特性。
///
/// # Safety
///
/// - `task` 必须是调用方有权修改的有效任务端口名；
/// - `address..address + size` 必须位于目标任务的已映射地址空间内，且调用方
///   有权修改其保护属性；`new_protection` 必须是合法的 `vm_prot_t` 组合；
/// - 修改当前任务正在执行的代码、栈或数据页保护可能使后续访问触发访问异常，
///   调用方需确保不会破坏正在使用的映射。
///
/// # Errors
///
/// - 解析不到 libSystem 的 `mach_vm_protect` 时返回 [`ErrType::Other`]；
/// - 内核返回非零 `kern_return_t` 时返回 [`ErrType::SysCallRet`]（载荷为原始
///   `kern_return_t`）。
///
/// # Examples
///
/// ```rust,no_run
/// use lib_unknown_sys::os::macos::{mach, mach_exc};
///
/// let task = mach_exc::mach_task_self();
/// // SAFETY: 示例仅演示接口；实际调用需传入有效任务端口与映射范围。
/// let _ = unsafe { mach::mach_vm_protect(task, 0, 4096, false, 0) };
/// ```
#[poly]
pub unsafe fn mach_vm_protect(
    task: MachPort,
    address: u64,
    size: u64,
    set_maximum: bool,
    new_protection: i32,
) -> SysResult {
    type Fn = unsafe extern "C" fn(MachPort, u64, u64, c_int, c_int) -> KernReturn;
    // SAFETY: 解析到的符号为 libSystem `mach_vm_protect`，ABI 签名一致。
    let function = unsafe { resolve_now::<Fn>(c"mach_vm_protect") }
        .ok_or_else(|| missing("mach_vm_protect"))?;
    // SAFETY: 参数均为按值传递或由调用方按安全契约保证有效的任务/映射范围。
    let kr = unsafe {
        function(
            task,
            address,
            size,
            if set_maximum { 1 } else { 0 },
            new_protection,
        )
    };
    if kr != 0 {
        return Err(kern_failure(kr));
    }
    Ok(())
}
