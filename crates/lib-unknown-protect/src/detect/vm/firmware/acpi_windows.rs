//! Windows ACPI FADT Hypervisor Vendor Identity 探针。
//!
//! 以只读、低权限方式调用 `kernel32` 的 `GetSystemFirmwareTable('ACPI', 'FACP', ...)`
//! 读取原始 ACPI FADT 表，检查 ACPI 6.0+ 定义的 8 字节 Hypervisor Vendor Identity
//! （表内偏移 268）是否包含任何非零字节（全 NUL 视为未填写）。API 不可用、表头/
//! 长度损坏、表大小超限或表长度不足以包含该字段时返回 `None`。

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve_now;

/// `GetSystemFirmwareTable` 的函数指针类型。
type GetSystemFirmwareTableFn = unsafe extern "system" fn(u32, u32, *mut c_void, u32) -> u32;

/// `FirmwareTableProviderSignature`：`'ACPI'`。
const PROVIDER_ACPI: u32 = u32::from_be_bytes(*b"ACPI");

/// ACPI 表标识：FADT 的 `'FACP'` 签名（小端字节 `b"FACP"`，数值 `0x5043_4146`）。
const TABLE_FACP: u32 = u32::from_le_bytes(*b"FACP");

/// 单个 ACPI 固件表的保守长度上限（64 KiB）。
///
/// FADT 等单表远小于该值；超限视为异常返回值，不进行分配。
const MAX_ACPI_TABLE_LEN: usize = 64 * 1024;

/// 读取表签名与表长度所需的最小 ACPI 表头长度。
const ACPI_HEADER_LEN: usize = 8;

/// FADT（ACPI 6.0+）中 Hypervisor Vendor Identity 字段的偏移。
const FADT_HYPERVISOR_VENDOR_OFFSET: usize = 268;

/// FADT 中 Hypervisor Vendor Identity 字段的长度。
const FADT_HYPERVISOR_VENDOR_LEN: usize = 8;

/// 包含 Hypervisor Vendor Identity 字段所需的最小 FADT 表长度。
const FADT_MIN_LEN: usize = FADT_HYPERVISOR_VENDOR_OFFSET + FADT_HYPERVISOR_VENDOR_LEN;

/// FADT 的 ACPI 表签名。
const FADT_SIGNATURE: &[u8; 4] = b"FACP";

/// FADT 最小修订版本（ACPI 6.0 引入 Hypervisor Vendor Identity 字段）。
const FADT_MIN_REVISION: u8 = 6;

/// 判断 8 字节 Hypervisor Vendor Identity 是否包含任何非零字节。
///
/// 全 NUL 视为未填写；全 ASCII 空白但非零同样视为字段已填写（风险）。
#[poly]
fn has_hypervisor_vendor_identity(field: &[u8]) -> bool {
    field.iter().any(|&byte| byte != 0)
}

/// 解析 ACPI FADT（`FACP`）缓冲区并判定是否填写了 Hypervisor Vendor Identity。
///
/// 返回 `Some(true)` 表示字段全 NUL（通过），`Some(false)` 表示存在非零字节
/// （风险，包括仅含 ASCII 空白的非零字段）；缓冲区不足 8 字节、签名不是
/// `FACP`、表长度小于 276 或超过缓冲区实际长度时返回 `None`。
#[poly]
fn evaluate_acpi_fadt_table(buffer: &[u8]) -> Option<bool> {
    if buffer.len() < ACPI_HEADER_LEN {
        return None;
    }
    if &buffer[..4] != FADT_SIGNATURE {
        return None;
    }
    let table_len = usize::try_from(u32::from_le_bytes([
        buffer[4], buffer[5], buffer[6], buffer[7],
    ]))
    .ok()?;
    if table_len < FADT_MIN_LEN || table_len > buffer.len() {
        return None;
    }
    // ACPI 头部 revision 在偏移 8，checksum 在偏移 9；校验和覆盖整个 table_len。
    if buffer[8] < FADT_MIN_REVISION {
        return None;
    }
    let checksum = buffer[..table_len]
        .iter()
        .fold(0u8, |acc, &byte| acc.wrapping_add(byte));
    if checksum != 0 {
        return None;
    }
    let field = &buffer[FADT_HYPERVISOR_VENDOR_OFFSET..FADT_MIN_LEN];
    Some(!has_hypervisor_vendor_identity(field))
}

/// 判断 `GetSystemFirmwareTable` 返回的表长度是否在保守上限内。
#[poly]
fn acpi_table_len_within_limit(len: usize) -> bool {
    len > 0 && len <= MAX_ACPI_TABLE_LEN
}

/// 通过 `kernel32!GetSystemFirmwareTable` 读取一次原始 ACPI FADT（`'FACP'`）表。
///
/// 先查询所需大小，再分配并读取；符号解析失败、大小为 0、超过
/// [`MAX_ACPI_TABLE_LEN`]、分配失败或第二次调用返回 0 / 超出缓冲长度时返回
/// `None`。
#[poly]
fn read_acpi_fadt_table() -> Option<Vec<u8>> {
    let name_bytes = hide_bytes!(b"GetSystemFirmwareTable\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: `GetSystemFirmwareTableFn` 与 kernel32!GetSystemFirmwareTable 的
    // `(DWORD, DWORD, PVOID, DWORD) -> DWORD` Win32 ABI 签名一致。
    let get_table: GetSystemFirmwareTableFn = unsafe { resolve_now(name) }?;

    // SAFETY: 空缓冲区、大小 0 是 API 文档允许的大小查询用法，不写入内存。
    let required = unsafe { get_table(PROVIDER_ACPI, TABLE_FACP, ptr::null_mut(), 0) };
    let required_len = usize::try_from(required).ok()?;
    if !acpi_table_len_within_limit(required_len) {
        return None;
    }
    let mut buffer: Vec<u8> = Vec::new();
    buffer.try_reserve_exact(required_len).ok()?;
    buffer.resize(required_len, 0);

    // SAFETY: `buffer` 已分配 `required_len` 字节可写内存且指针有效；
    // 传入的大小不超过缓冲区实际长度。
    let written = unsafe {
        get_table(
            PROVIDER_ACPI,
            TABLE_FACP,
            buffer.as_mut_ptr().cast::<c_void>(),
            required,
        )
    };
    let written_len = usize::try_from(written).ok()?;
    if written_len != required_len || written_len > buffer.len() {
        return None;
    }
    buffer.truncate(written_len);
    Some(buffer)
}

/// 读取 Windows ACPI FADT 并检查 Hypervisor Vendor Identity 是否非零。
///
/// 返回 `Some(token)`：校验为 `true` 表示字段全 NUL（通过），`false` 表示字段
/// 含非零字节（命中风险）。API 解析失败、表数据损坏、超限或 FADT 不包含该字段
/// 时返回 `None`。
#[poly]
pub(super) fn windows_acpi_hypervisor_vendor() -> Option<u64> {
    let buffer = read_acpi_fadt_table()?;
    evaluate_acpi_fadt_table(&buffer).map(crate::step_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use lib_unknown_opaque::verify;

    /// 构造带 `FACP` 签名与指定声明长度的 FADT 测试缓冲区，并写入厂商字段。
    ///
    /// 缓冲区固定为 276 字节；`vendor` 超过 8 字节的部分被截断。
    #[poly]
    fn refresh_checksum(table: &mut [u8]) {
        if table.len() < 10 {
            return;
        }
        table[9] = 0;
        let sum = table.iter().fold(0u8, |acc, &byte| acc.wrapping_add(byte));
        table[9] = 0u8.wrapping_sub(sum);
    }

    #[poly]
    fn facp_fixture(declared_len: u32, vendor: &[u8]) -> Vec<u8> {
        let mut table = vec![0u8; FADT_MIN_LEN];
        table[..4].copy_from_slice(FADT_SIGNATURE);
        table[4..8].copy_from_slice(&declared_len.to_le_bytes());
        table[8] = FADT_MIN_REVISION;
        let len = vendor.len().min(FADT_HYPERVISOR_VENDOR_LEN);
        table[FADT_HYPERVISOR_VENDOR_OFFSET..FADT_HYPERVISOR_VENDOR_OFFSET + len]
            .copy_from_slice(&vendor[..len]);
        refresh_checksum(&mut table);
        table
    }

    /// 探针常量与文档中的多字符签名及字段偏移一致。
    #[test]
    fn constants_match_acpi_layout() {
        assert_eq!(PROVIDER_ACPI, 0x4143_5049);
        assert_eq!(TABLE_FACP.to_le_bytes(), *b"FACP");
        assert_eq!(TABLE_FACP, 0x5043_4146);
        assert_eq!(FADT_HYPERVISOR_VENDOR_OFFSET, 268);
        assert_eq!(FADT_MIN_LEN, 276);
        assert_eq!(MAX_ACPI_TABLE_LEN, 64 * 1024);
    }

    /// 合法的全零 FADT 判定为通过。
    #[test]
    fn zero_vendor_identity_passes() {
        let table = facp_fixture(276, &[]);
        assert_eq!(evaluate_acpi_fadt_table(&table), Some(true));
        let nuls = facp_fixture(276, b"\0\0\0\0\0\0\0\0");
        assert_eq!(evaluate_acpi_fadt_table(&nuls), Some(true));
    }

    /// 非零 vendor identity 判定为风险，包括带 NUL 填充的短签名。
    #[test]
    fn non_empty_vendor_identity_is_risk() {
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"Microsoft Hv")),
            Some(false)
        );
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"KVM\0\0\0\0\0")),
            Some(false)
        );
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"XenVMMXen")),
            Some(false)
        );
    }

    /// 仅全 NUL 字段视为未填写；全 ASCII 空白但非零仍属于已填写（风险）。
    #[test]
    fn blank_non_zero_vendor_identity_is_risk() {
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"\0\0\0\0\0\0\0\0")),
            Some(true)
        );
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"   \t\n\0\0")),
            Some(false)
        );
        assert_eq!(
            evaluate_acpi_fadt_table(&facp_fixture(276, b"        ")),
            Some(false)
        );
    }

    /// 表长度上限检查：0 与超过 64 KiB 的值被拒绝。
    #[test]
    fn table_len_limit_rejects_zero_and_oversized() {
        assert!(!acpi_table_len_within_limit(0));
        assert!(acpi_table_len_within_limit(1));
        assert!(acpi_table_len_within_limit(FADT_MIN_LEN));
        assert!(acpi_table_len_within_limit(MAX_ACPI_TABLE_LEN));
        assert!(!acpi_table_len_within_limit(MAX_ACPI_TABLE_LEN + 1));
        assert!(!acpi_table_len_within_limit(usize::MAX));
    }

    /// 声明长度小于 276 时无法判定，返回 `None`。
    #[test]
    fn fadt_shorter_than_vendor_field_returns_none() {
        assert_eq!(evaluate_acpi_fadt_table(&facp_fixture(275, &[])), None);
        assert_eq!(evaluate_acpi_fadt_table(&facp_fixture(0, &[])), None);

        let mut short = vec![0u8; 100];
        short[..4].copy_from_slice(FADT_SIGNATURE);
        short[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(evaluate_acpi_fadt_table(&short), None);
    }

    /// 真实 VirtualBox 固件形状：rev4 / 244 字节的合法 FADT 不含字段，返回 `None`。
    #[test]
    fn acpi_4_0_fadt_without_hypervisor_field_returns_none() {
        let mut table = vec![0u8; 244];
        table[..4].copy_from_slice(FADT_SIGNATURE);
        table[4..8].copy_from_slice(&244u32.to_le_bytes());
        table[8] = 4;
        refresh_checksum(&mut table);
        assert_eq!(
            table.iter().fold(0u8, |acc, &byte| acc.wrapping_add(byte)),
            0
        );
        assert_eq!(evaluate_acpi_fadt_table(&table), None);
    }

    /// 声明长度超过缓冲区长度时视为损坏，返回 `None`。
    #[test]
    fn declared_length_beyond_buffer_returns_none() {
        assert_eq!(evaluate_acpi_fadt_table(&facp_fixture(277, &[])), None);
        assert_eq!(evaluate_acpi_fadt_table(&facp_fixture(u32::MAX, &[])), None);

        let mut truncated = vec![0u8; FADT_MIN_LEN - 1];
        truncated[..4].copy_from_slice(FADT_SIGNATURE);
        truncated[4..8].copy_from_slice(&276u32.to_le_bytes());
        assert_eq!(evaluate_acpi_fadt_table(&truncated), None);
    }

    #[test]
    fn revision_and_checksum_are_validated() {
        let mut old_rev = facp_fixture(276, &[]);
        old_rev[8] = 5;
        refresh_checksum(&mut old_rev);
        assert_eq!(evaluate_acpi_fadt_table(&old_rev), None);

        let mut bad_checksum = facp_fixture(276, &[]);
        bad_checksum[9] ^= 0x55;
        assert_eq!(evaluate_acpi_fadt_table(&bad_checksum), None);
    }

    /// 声明长度大于 276 且缓冲区完整时仍可读取字段。
    #[test]
    fn longer_fadt_within_buffer_is_accepted() {
        let mut risk = facp_fixture(300, b"KVMKVMKV");
        risk.resize(300, 0);
        assert_eq!(evaluate_acpi_fadt_table(&risk), Some(false));

        let mut pass = facp_fixture(300, &[]);
        pass.resize(300, 0);
        assert_eq!(evaluate_acpi_fadt_table(&pass), Some(true));
    }

    /// 签名不是 `FACP` 时返回 `None`。
    #[test]
    fn wrong_signature_returns_none() {
        let mut other = facp_fixture(276, b"KVMKVMKV");
        other[..4].copy_from_slice(b"APIC");
        assert_eq!(evaluate_acpi_fadt_table(&other), None);

        let mut lowercase = facp_fixture(276, &[]);
        lowercase[..4].copy_from_slice(b"facp");
        assert_eq!(evaluate_acpi_fadt_table(&lowercase), None);
    }

    /// 表头截断、空缓冲区或缺少签名时返回 `None` 且不 panic。
    #[test]
    fn truncated_header_returns_none() {
        assert_eq!(evaluate_acpi_fadt_table(&[]), None);
        assert_eq!(evaluate_acpi_fadt_table(b"FACP"), None);
        assert_eq!(evaluate_acpi_fadt_table(b"FACP\x00\x00"), None);

        let mut no_signature = vec![0u8; FADT_MIN_LEN];
        no_signature[4..8].copy_from_slice(&276u32.to_le_bytes());
        assert_eq!(evaluate_acpi_fadt_table(&no_signature), None);
    }

    /// 探针返回的令牌可被统一校验。
    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = windows_acpi_hypervisor_vendor() {
            assert!(verify(token).is_ok());
        }
    }
}
