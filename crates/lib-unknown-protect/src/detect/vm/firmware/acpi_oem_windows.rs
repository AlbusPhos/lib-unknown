//! Windows ACPI OEM ID / Table ID 探针。
//!
//! 通过 `kernel32!GetSystemFirmwareTable('ACPI', table_id)` 只读读取多张原始
//! ACPI 表，校验签名、声明长度、revision 与完整 checksum 后，匹配 VirtualBox
//! 的 `VBOX  ` OEM ID 或 `VBOX*` Table ID。与 FADT Hypervisor Vendor Identity
//! 探针相互独立：本探针不要求 ACPI 6.0 扩展字段。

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

/// 单张 ACPI 表的保守长度上限（64 KiB）。
const MAX_ACPI_TABLE_LEN: usize = 64 * 1024;

/// ACPI 公共表头最小长度（含 OEM ID 与 OEM Table ID）。
const ACPI_HEADER_LEN: usize = 36;

/// 在原始 ACPI 表头中定位 OEM ID。
const ACPI_OEM_ID_OFFSET: usize = 10;

/// 在原始 ACPI 表头中定位 OEM Table ID。
const ACPI_OEM_TABLE_ID_OFFSET: usize = 16;

/// 需要检查的 ACPI 表签名与 `GetSystemFirmwareTable` 小端 Table ID。
const TARGET_TABLES: [([u8; 4], u32); 6] = [
    (*b"FACP", u32::from_le_bytes(*b"FACP")),
    (*b"DSDT", u32::from_le_bytes(*b"DSDT")),
    (*b"XSDT", u32::from_le_bytes(*b"XSDT")),
    (*b"APIC", u32::from_le_bytes(*b"APIC")),
    (*b"TPM2", u32::from_le_bytes(*b"TPM2")),
    (*b"SSDT", u32::from_le_bytes(*b"SSDT")),
];

/// 单张 ACPI 表的读取结果。
enum AcpiTableRead {
    /// API 返回 0（表不存在）。
    Missing,
    /// 大小超限、分配/读取失败或返回长度不一致。
    Malformed,
    /// 完整读取到的原始表字节。
    Table(Vec<u8>),
}

/// 读取一张原始 ACPI 表。
#[poly]
fn read_acpi_table(get_table: GetSystemFirmwareTableFn, table_id: u32) -> AcpiTableRead {
    // SAFETY: 空缓冲区、大小 0 是 API 文档允许的大小查询用法。
    let required = unsafe { get_table(PROVIDER_ACPI, table_id, ptr::null_mut(), 0) };
    if required == 0 {
        return AcpiTableRead::Missing;
    }
    let Ok(required_len) = usize::try_from(required) else {
        return AcpiTableRead::Malformed;
    };
    if required_len > MAX_ACPI_TABLE_LEN {
        return AcpiTableRead::Malformed;
    }
    let mut buffer: Vec<u8> = Vec::new();
    if buffer.try_reserve_exact(required_len).is_err() {
        return AcpiTableRead::Malformed;
    }
    buffer.resize(required_len, 0);
    // SAFETY: `buffer` 拥有 `required_len` 字节可写内存且指针有效；传入大小
    // 不超过缓冲区实际长度。
    let written = unsafe {
        get_table(
            PROVIDER_ACPI,
            table_id,
            buffer.as_mut_ptr().cast::<c_void>(),
            required,
        )
    };
    if written != required {
        return AcpiTableRead::Malformed;
    }
    buffer.truncate(required_len);
    AcpiTableRead::Table(buffer)
}

/// 校验原始 ACPI 表并判定是否带有 VirtualBox OEM/Table ID。
///
/// 校验项：长度至少 36 字节、签名等于 `expected_signature`、声明长度在
/// `36..=64KiB` 且不超过缓冲长度、revision 非 0、按声明长度求和的 checksum
/// 为 0。合法表中 OEM ID 精确等于 `VBOX  `（保留两个尾空格）或 OEM Table ID
/// 以 ASCII 大小写不敏感的 `VBOX` 开头且余下为可打印 ASCII/空格/NUL 时返回
/// `Some(true)`；合法但未命中返回 `Some(false)`；任何畸形返回 `None`。
#[poly]
fn evaluate_acpi_table(buffer: &[u8], expected_signature: &[u8; 4]) -> Option<bool> {
    if buffer.len() < ACPI_HEADER_LEN {
        return None;
    }
    if &buffer[..4] != expected_signature {
        return None;
    }
    let declared_len = usize::try_from(u32::from_le_bytes([
        buffer[4], buffer[5], buffer[6], buffer[7],
    ]))
    .ok()?;
    if declared_len < ACPI_HEADER_LEN
        || declared_len > MAX_ACPI_TABLE_LEN
        || declared_len > buffer.len()
    {
        return None;
    }
    if buffer[8] == 0 {
        return None;
    }
    let checksum = buffer[..declared_len]
        .iter()
        .fold(0u8, |acc, &byte| acc.wrapping_add(byte));
    if checksum != 0 {
        return None;
    }

    let oem_id = &buffer[ACPI_OEM_ID_OFFSET..ACPI_OEM_ID_OFFSET + 6];
    let table_id = &buffer[ACPI_OEM_TABLE_ID_OFFSET..ACPI_OEM_TABLE_ID_OFFSET + 8];
    let oem_is_vbox = oem_id == hide_bytes!(b"VBOX  ");
    let table_has_vbox_prefix = table_id[..4].eq_ignore_ascii_case(&hide_bytes!(b"VBOX"))
        && table_id[4..].iter().all(|&byte| {
            byte == 0 || byte == b' ' || (byte.is_ascii_graphic() && !byte.is_ascii_lowercase())
        })
        && table_id[4..]
            .iter()
            .any(|&byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    Some(oem_is_vbox || table_has_vbox_prefix)
}

/// 读取 Windows ACPI OEM 表并检查 VirtualBox OEM ID / Table ID。
///
/// 成功读取至少一张校验有效的目标表（FACP/DSDT/XSDT/APIC/TPM2/SSDT）时：
/// 任一表命中 `VBOX  ` OEM ID 或 `VBOX*` Table ID 返回风险令牌（校验 `false`），
/// 全部合法但未命中返回通过令牌（校验 `true`）。API 解析失败、存在但读取失败
/// 或畸形表、或六张表全部缺失时返回 `None`。
#[poly]
pub(super) fn windows_acpi_oem_fingerprint() -> Option<u64> {
    let name_bytes = hide_bytes!(b"GetSystemFirmwareTable\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: 函数指针类型与 kernel32!GetSystemFirmwareTable 的 ABI 签名一致；
    // kernel32 为进程启动时已加载的系统模块。
    let get_table: GetSystemFirmwareTableFn = unsafe { resolve_now(name) }?;

    let mut saw_valid = false;
    let mut hit = false;
    for &(signature, table_id) in &TARGET_TABLES {
        let buffer = match read_acpi_table(get_table, table_id) {
            AcpiTableRead::Missing => continue,
            AcpiTableRead::Malformed => return None,
            AcpiTableRead::Table(buffer) => buffer,
        };
        let table_hit = evaluate_acpi_table(&buffer, &signature)?;
        saw_valid = true;
        hit |= table_hit;
    }
    if !saw_valid {
        return None;
    }
    Some(crate::step_token(!hit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use lib_unknown_opaque::verify;

    /// 刷新 ACPI 表 checksum。
    #[poly]
    fn refresh_checksum(table: &mut [u8]) {
        if table.len() < 10 {
            return;
        }
        table[9] = 0;
        let sum = table.iter().fold(0u8, |acc, &byte| acc.wrapping_add(byte));
        table[9] = 0u8.wrapping_sub(sum);
    }

    /// 构造最小合法 ACPI 表夹具。
    #[poly]
    fn acpi_fixture(
        signature: &[u8; 4],
        oem_id: &[u8; 6],
        table_id: &[u8; 8],
        revision: u8,
        declared_len: u32,
    ) -> Vec<u8> {
        let mut table = vec![0u8; ACPI_HEADER_LEN];
        table[..4].copy_from_slice(signature);
        table[4..8].copy_from_slice(&declared_len.to_le_bytes());
        table[8] = revision;
        table[ACPI_OEM_ID_OFFSET..ACPI_OEM_ID_OFFSET + 6].copy_from_slice(oem_id);
        table[ACPI_OEM_TABLE_ID_OFFSET..ACPI_OEM_TABLE_ID_OFFSET + 8].copy_from_slice(table_id);
        refresh_checksum(&mut table);
        table
    }

    /// VirtualBox OEM ID / Table ID 命中；BGRT 等通用表不误报。
    #[test]
    fn vbox_oem_and_table_id_match() {
        let facp = acpi_fixture(b"FACP", b"VBOX  ", b"VBOXFACP", 4, 36);
        assert_eq!(evaluate_acpi_table(&facp, b"FACP"), Some(true));

        let dsdt = acpi_fixture(b"DSDT", b"VBOX  ", b"VBOXBIOS", 2, 36);
        assert_eq!(evaluate_acpi_table(&dsdt, b"DSDT"), Some(true));

        // 仅 OEM ID 或仅 Table ID 命中仍按 VBox 处理（部分字段改写）。
        let oem_only = acpi_fixture(b"FACP", b"VBOX  ", b"OTHERFAC", 4, 36);
        assert_eq!(evaluate_acpi_table(&oem_only, b"FACP"), Some(true));
        let table_only = acpi_fixture(b"FACP", b"INTEL ", b"VBOXFACP", 4, 36);
        assert_eq!(evaluate_acpi_table(&table_only, b"FACP"), Some(true));

        let bgrt = acpi_fixture(b"BGRT", b"INTEL ", b"EDK2    ", 1, 36);
        assert_eq!(evaluate_acpi_table(&bgrt, b"BGRT"), Some(false));

        // 注册表风格 VBOX__ 不是原始 ACPI 字段，不能匹配。
        let underscore = acpi_fixture(b"FACP", b"VBOX__", b"OTHERFAC", 4, 36);
        assert_eq!(evaluate_acpi_table(&underscore, b"FACP"), Some(false));
    }

    /// 畸形、截断、错误签名、错误 checksum 与非法 revision 返回 `None`。
    #[test]
    fn malformed_acpi_tables_return_none() {
        let valid = acpi_fixture(b"FACP", b"VBOX  ", b"VBOXFACP", 4, 36);
        assert_eq!(evaluate_acpi_table(&[], b"FACP"), None);
        assert_eq!(
            evaluate_acpi_table(&valid[..ACPI_HEADER_LEN - 1], b"FACP"),
            None
        );
        assert_eq!(evaluate_acpi_table(&valid, b"DSDT"), None);

        let mut bad_len = valid.clone();
        bad_len[4..8].copy_from_slice(&35u32.to_le_bytes());
        refresh_checksum(&mut bad_len);
        assert_eq!(evaluate_acpi_table(&bad_len, b"FACP"), None);

        let mut too_long = valid.clone();
        too_long[4..8].copy_from_slice(&((MAX_ACPI_TABLE_LEN + 1) as u32).to_le_bytes());
        assert_eq!(evaluate_acpi_table(&too_long, b"FACP"), None);

        let mut bad_sum = valid.clone();
        bad_sum[9] ^= 0x55;
        assert_eq!(evaluate_acpi_table(&bad_sum, b"FACP"), None);

        let zero_rev = acpi_fixture(b"FACP", b"VBOX  ", b"VBOXFACP", 0, 36);
        assert_eq!(evaluate_acpi_table(&zero_rev, b"FACP"), None);

        // 合法但非 VBox 且默认长度超过缓冲的表也必须保守返回 `None`。
        let mut extended = acpi_fixture(b"FACP", b"INTEL ", b"EDK2    ", 4, 40);
        extended.resize(40, 0);
        refresh_checksum(&mut extended);
        assert_eq!(evaluate_acpi_table(&extended, b"FACP"), Some(false));
        assert_eq!(evaluate_acpi_table(&extended[..39], b"FACP"), None);
    }

    /// 探针返回的令牌可被统一校验。
    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = windows_acpi_oem_fingerprint() {
            assert!(verify(token).is_ok());
        }
    }
}
