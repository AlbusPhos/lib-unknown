// SPDX-License-Identifier: MPL-2.0

//! Windows 固件表（`GetSystemFirmwareTable`）读取与 ACPI 公共校验辅助。
//!
//! 仅用于 Windows 固件探针内部：统一按需解析 `kernel32!GetSystemFirmwareTable`，
//! 实现两阶段有界读取，并提供 ACPI 表头 / 长度 / revision / checksum 公共校验。

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve_now;

/// `GetSystemFirmwareTable` 的函数指针类型。
pub(super) type GetSystemFirmwareTableFn =
    unsafe extern "system" fn(u32, u32, *mut c_void, u32) -> u32;

/// `FirmwareTableProviderSignature`：`'ACPI'`。
pub(super) const PROVIDER_ACPI: u32 = u32::from_be_bytes(*b"ACPI");

/// 单张 ACPI 表的保守长度上限（64 KiB）。
pub(super) const MAX_ACPI_TABLE_LEN: usize = 64 * 1024;

/// 原始固件表读取结果。
pub(super) enum FirmwareTableRead {
    /// API 返回 0（表不存在）。
    Missing,
    /// 大小超限、分配/读取失败或返回长度不一致。
    Malformed,
    /// 完整读取到的原始表字节。
    Table(Vec<u8>),
}

/// 通过 `kernel32!GetSystemFirmwareTable` 解析系统导出函数指针。
///
/// 解析失败时返回 `None`。
#[poly]
pub(super) fn resolve_get_system_firmware_table() -> Option<GetSystemFirmwareTableFn> {
    let name_bytes = hide_bytes!(b"GetSystemFirmwareTable\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: 函数指针类型与 kernel32!GetSystemFirmwareTable 的
    // `(DWORD, DWORD, PVOID, DWORD) -> DWORD` ABI 签名一致；
    // kernel32 为进程启动时已加载的系统模块。
    unsafe { resolve_now(name) }
}

/// 判断 `GetSystemFirmwareTable` 返回的表长度是否在保守上限内。
#[poly]
pub(super) fn table_len_within_limit(len: usize, max_len: usize) -> bool {
    len > 0 && len <= max_len
}

/// 读取一张原始固件表。
///
/// 先查询所需大小，再分配并读取；`required` 为 0 返回
/// [`FirmwareTableRead::Missing`]，大小为 0（在 `usize` 转换后）、超过
/// `max_len`、分配失败、第二次调用返回非预期长度或超出缓冲长度时返回
/// [`FirmwareTableRead::Malformed`]。
#[poly]
pub(super) fn read_firmware_table(
    get_table: GetSystemFirmwareTableFn,
    provider: u32,
    table_id: u32,
    max_len: usize,
) -> FirmwareTableRead {
    // SAFETY: 空缓冲区、大小 0 是 API 文档允许的大小查询用法，不写入内存。
    let required = unsafe { get_table(provider, table_id, ptr::null_mut(), 0) };
    if required == 0 {
        return FirmwareTableRead::Missing;
    }
    let Ok(required_len) = usize::try_from(required) else {
        return FirmwareTableRead::Malformed;
    };
    if !table_len_within_limit(required_len, max_len) {
        return FirmwareTableRead::Malformed;
    }
    let mut buffer: Vec<u8> = Vec::new();
    if buffer.try_reserve_exact(required_len).is_err() {
        return FirmwareTableRead::Malformed;
    }
    buffer.resize(required_len, 0);
    // SAFETY: `buffer` 已分配 `required_len` 字节可写内存且指针有效；
    // 传入的大小不超过缓冲区实际长度。
    let written = unsafe {
        get_table(
            provider,
            table_id,
            buffer.as_mut_ptr().cast::<c_void>(),
            required,
        )
    };
    let Ok(written_len) = usize::try_from(written) else {
        return FirmwareTableRead::Malformed;
    };
    if written_len != required_len || written_len > buffer.len() {
        return FirmwareTableRead::Malformed;
    }
    buffer.truncate(written_len);
    FirmwareTableRead::Table(buffer)
}

/// 按最小声明长度、上限与最小 revision 校验 ACPI 表头并验证 checksum。
///
/// 校验项：缓冲至少包含签名、长度、revision 与 checksum 字段（10 字节）；
/// 签名等于 `expected_signature`；小端声明长度位于
/// `min_declared_len..=max_declared_len` 且不超过缓冲长度；revision 非 0 且不小于
/// `min_revision`；按声明长度求和的 checksum 为 0。成功时返回声明长度。
#[poly]
pub(super) fn validate_acpi_table(
    buffer: &[u8],
    expected_signature: &[u8; 4],
    min_declared_len: usize,
    max_declared_len: usize,
    min_revision: u8,
) -> Option<usize> {
    if buffer.len() < 10 {
        return None;
    }
    if &buffer[..4] != expected_signature {
        return None;
    }
    let declared_len = usize::try_from(u32::from_le_bytes([
        buffer[4], buffer[5], buffer[6], buffer[7],
    ]))
    .ok()?;
    if declared_len < min_declared_len
        || declared_len > max_declared_len
        || declared_len > buffer.len()
    {
        return None;
    }
    if buffer[8] < min_revision || buffer[8] == 0 {
        return None;
    }
    let checksum = buffer[..declared_len]
        .iter()
        .fold(0u8, |acc, &byte| acc.wrapping_add(byte));
    if checksum != 0 {
        return None;
    }
    Some(declared_len)
}

/// 刷新 ACPI 表 checksum（测试夹具辅助）。
#[cfg(test)]
#[poly]
pub(super) fn refresh_checksum(table: &mut [u8]) {
    if table.len() < 10 {
        return;
    }
    table[9] = 0;
    let sum = table.iter().fold(0u8, |acc, &byte| acc.wrapping_add(byte));
    table[9] = 0u8.wrapping_sub(sum);
}
