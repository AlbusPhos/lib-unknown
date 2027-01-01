// SPDX-License-Identifier: MPL-2.0

//! Windows ACPI FADT Hypervisor Vendor Identity 探针。
//!
//! 以只读、低权限方式调用 `kernel32` 的 `GetSystemFirmwareTable('ACPI', 'FACP', ...)`
//! 读取原始 ACPI FADT 表，检查 ACPI 6.0+ 定义的 8 字节 Hypervisor Vendor Identity
//! （表内偏移 268）是否包含任何非零字节（全 NUL 视为未填写）。API 不可用、表头/
//! 长度损坏、表大小超限或表长度不足以包含该字段时返回 `None`。

use lib_unknown_polymorphism::poly;

use super::windows_common::{
    FirmwareTableRead, MAX_ACPI_TABLE_LEN, PROVIDER_ACPI, read_firmware_table,
    resolve_get_system_firmware_table, validate_acpi_table,
};

/// ACPI 表标识：FADT 的 `'FACP'` 签名（小端字节 `b"FACP"`，数值 `0x5043_4146`）。
const TABLE_FACP: u32 = u32::from_le_bytes(*b"FACP");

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
    validate_acpi_table(
        buffer,
        FADT_SIGNATURE,
        FADT_MIN_LEN,
        MAX_ACPI_TABLE_LEN,
        FADT_MIN_REVISION,
    )?;
    let field = &buffer[FADT_HYPERVISOR_VENDOR_OFFSET..FADT_MIN_LEN];
    Some(!has_hypervisor_vendor_identity(field))
}

/// 读取 Windows ACPI FADT 并检查 Hypervisor Vendor Identity 是否非零。
///
/// 返回 `Some(token)`：校验为 `true` 表示字段全 NUL（通过），`false` 表示字段
/// 含非零字节（命中风险）。API 解析失败、表数据损坏、超限或 FADT 不包含该字段
/// 时返回 `None`。
#[poly]
pub(super) fn windows_acpi_hypervisor_vendor() -> Option<u64> {
    let get_table = resolve_get_system_firmware_table()?;
    let buffer = match read_firmware_table(get_table, PROVIDER_ACPI, TABLE_FACP, MAX_ACPI_TABLE_LEN)
    {
        FirmwareTableRead::Table(buffer) => buffer,
        FirmwareTableRead::Missing | FirmwareTableRead::Malformed => return None,
    };
    evaluate_acpi_fadt_table(&buffer)
        .map(|pass| crate::step_token(pass, crate::scores::VM_WINDOWS_ACPI_HYPERVISOR_VENDOR))
}

#[cfg(test)]
mod tests {
    use super::super::windows_common::refresh_checksum;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use lib_unknown_opaque::verify;

    /// 构造带 `FACP` 签名与指定声明长度的 FADT 测试缓冲区，并写入厂商字段。
    ///
    /// 缓冲区固定为 276 字节；`vendor` 超过 8 字节的部分被截断。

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
        use super::super::windows_common::table_len_within_limit;

        assert!(!table_len_within_limit(0, MAX_ACPI_TABLE_LEN));
        assert!(table_len_within_limit(1, MAX_ACPI_TABLE_LEN));
        assert!(table_len_within_limit(FADT_MIN_LEN, MAX_ACPI_TABLE_LEN));
        assert!(table_len_within_limit(
            MAX_ACPI_TABLE_LEN,
            MAX_ACPI_TABLE_LEN
        ));
        assert!(!table_len_within_limit(
            MAX_ACPI_TABLE_LEN + 1,
            MAX_ACPI_TABLE_LEN
        ));
        assert!(!table_len_within_limit(usize::MAX, MAX_ACPI_TABLE_LEN));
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

    /// 合成的 244 字节 FADT 形状（rev4，不含 hypervisor vendor 字段）返回 `None`。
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
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_probe_returns_verifiable_token() {
        if let Some(token) = windows_acpi_hypervisor_vendor() {
            assert!(verify(token).is_ok());
        }
    }
}
