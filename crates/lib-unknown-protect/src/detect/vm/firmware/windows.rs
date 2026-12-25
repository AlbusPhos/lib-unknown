//! Windows SMBIOS 探针。
//!
//! 以只读、低权限方式调用 `kernel32` 的 `GetSystemFirmwareTable('RSMB', 0, ...)`
//! 读取原始 SMBIOS 表，解析 BIOS / System / Baseboard 字段并与已知虚拟平台标识
//! 做精确或限定组合匹配。API 不可用、返回数据损坏或没有任何关键字段时返回 `None`。

use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::resolve::resolve_now;

/// `GetSystemFirmwareTable` 的函数指针类型。
type GetSystemFirmwareTableFn = unsafe extern "system" fn(u32, u32, *mut c_void, u32) -> u32;

/// `FirmwareTableProviderSignature`：`'RSMB'`（原始 SMBIOS）。
const PROVIDER_RSMB: u32 = 0x5253_4D42;

/// 单个原始 SMBIOS 表的保守长度上限（16 MiB）。
///
/// 真实 SMBIOS 表通常仅数十 KiB；超限视为异常返回值，不进行分配。
const MAX_SMBIOS_TABLE_LEN: usize = 16 * 1024 * 1024;

/// 解析后的 SMBIOS 关键字段；空切片表示缺失或空字符串。
struct DmiFields<'a> {
    /// Type 0：BIOS vendor 字符串。
    bios_vendor: &'a [u8],
    /// Type 0：BIOS version 字符串。
    bios_version: &'a [u8],
    /// Type 1：System manufacturer 字符串。
    system_manufacturer: &'a [u8],
    /// Type 1：System product 字符串。
    system_product: &'a [u8],
    /// Type 1：System serial number 字符串。
    system_serial: &'a [u8],
    /// Type 2：Baseboard manufacturer 字符串。
    board_manufacturer: &'a [u8],
    /// Type 2：Baseboard product 字符串。
    board_product: &'a [u8],
    /// Type 11：存在以 `vboxVer_` 开头且后缀非空的 OEM 字符串。
    oem_vbox_version: bool,
    /// Type 11：存在以 `vboxRev_` 开头且后缀非空的 OEM 字符串。
    oem_vbox_revision: bool,
}

/// 去除尾部 NUL、ASCII 空白与换行。
#[poly]
fn trim_trailing(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 {
        let last = bytes[end - 1];
        if last == 0 || last.is_ascii_whitespace() {
            end -= 1;
        } else {
            break;
        }
    }
    &bytes[..end]
}

/// 精确匹配字段值；空字段不匹配。
#[poly]
fn equals(field: &[u8], expected: &[u8]) -> bool {
    !field.is_empty() && field == expected
}

/// 忽略 ASCII 大小写精确匹配字段值；空字段不匹配。
#[poly]
fn equals_ignore_ascii_case(field: &[u8], expected: &[u8]) -> bool {
    !field.is_empty() && field.eq_ignore_ascii_case(expected)
}

/// 判断字段是否以指定前缀开头；空字段或空前缀不匹配。
#[poly]
fn starts_with(field: &[u8], prefix: &[u8]) -> bool {
    !field.is_empty() && !prefix.is_empty() && field.starts_with(prefix)
}

/// 忽略 ASCII 大小写判断字段是否以指定前缀开头；空字段或空前缀不匹配。
#[poly]
fn starts_with_ignore_ascii_case(field: &[u8], prefix: &[u8]) -> bool {
    !field.is_empty()
        && !prefix.is_empty()
        && field.len() >= prefix.len()
        && field[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// 判断字段是否包含指定字节串；空字段或空模式不匹配。
#[poly]
fn contains(field: &[u8], needle: &[u8]) -> bool {
    !field.is_empty()
        && !needle.is_empty()
        && field.windows(needle.len()).any(|window| window == needle)
}

/// 忽略 ASCII 大小写判断字段是否包含指定字节串；空字段或空模式不匹配。
#[poly]
fn contains_ignore_ascii_case(field: &[u8], needle: &[u8]) -> bool {
    !field.is_empty()
        && !needle.is_empty()
        && field
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 判定 Type 1 System Serial 是否为 VirtualBox 默认序列号前缀。
///
/// 要求以 `VirtualBox-` 开头且后缀非空；仅作为与其它 VirtualBox 字段组合的
/// 严格辅助信号，不单独凭此前缀判定。
#[poly]
fn is_virtualbox_serial(serial: &[u8]) -> bool {
    let prefix = hide_bytes!(b"VirtualBox-");
    starts_with(serial, &prefix) && serial.len() > prefix.len()
}

/// 判断 SMBIOS 字符串表中是否存在以 `prefix` 开头且后缀非空的字符串。
///
/// 仅扫描 `string_start..string_end` 范围内的 NUL 分隔字符串；区间边界非法、
/// 缺少双 NUL 终止或前缀为空时返回 `false`。
#[poly]
fn string_table_has_prefix(
    data: &[u8],
    string_start: usize,
    string_end: usize,
    prefix: &[u8],
) -> bool {
    if prefix.is_empty() || string_start > string_end || string_end > data.len() {
        return false;
    }
    if string_end - string_start < 2 {
        return false;
    }
    let term_start = string_end - 2;
    let mut pos = string_start;
    while pos < term_start {
        let mut end = pos;
        while end < term_start && data[end] != 0 {
            end += 1;
        }
        if end > pos && end - pos > prefix.len() && &data[pos..pos + prefix.len()] == prefix {
            return true;
        }
        if end >= term_start {
            break;
        }
        pos = end + 1;
    }
    false
}

/// 判定 SMBIOS 字段是否命中已知虚拟平台的高置信标识组合。
///
/// 返回 `true` 表示发现虚拟平台固件/厂商特征，`false` 表示未命中。
/// 所有规则均为精确匹配或限定前缀/组合匹配，不使用通用子串。
#[poly]
fn classify(fields: &DmiFields<'_>) -> bool {
    let sys_manufacturer = fields.system_manufacturer;
    let sys_product = fields.system_product;
    let bios_vendor = fields.bios_vendor;
    let bios_version = fields.bios_version;
    let board_manufacturer = fields.board_manufacturer;
    let board_product = fields.board_product;

    let virtualbox_identity = (equals(sys_manufacturer, &hide_bytes!(b"innotek GmbH"))
        && equals(sys_product, &hide_bytes!(b"VirtualBox")))
        || (equals(bios_vendor, &hide_bytes!(b"innotek GmbH"))
            && equals(bios_version, &hide_bytes!(b"VirtualBox")));
    let virtualbox_board = equals(board_manufacturer, &hide_bytes!(b"Oracle Corporation"))
        && equals(board_product, &hide_bytes!(b"VirtualBox"));
    let virtualbox_serial = is_virtualbox_serial(fields.system_serial)
        && (equals(sys_manufacturer, &hide_bytes!(b"innotek GmbH"))
            || equals(sys_product, &hide_bytes!(b"VirtualBox"))
            || equals(bios_vendor, &hide_bytes!(b"innotek GmbH"))
            || equals(board_manufacturer, &hide_bytes!(b"Oracle Corporation")));
    let virtualbox_oem_strings = fields.oem_vbox_version && fields.oem_vbox_revision;
    let virtualbox =
        virtualbox_identity || virtualbox_board || virtualbox_serial || virtualbox_oem_strings;

    // 单独的 SeaBIOS 在真机上也常见，不作为虚拟化证据。
    let qemu = equals_ignore_ascii_case(bios_vendor, &hide_bytes!(b"QEMU"))
        || equals_ignore_ascii_case(board_manufacturer, &hide_bytes!(b"QEMU"))
        || (equals_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"QEMU"))
            && starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"Standard PC")));

    let vmware = equals(sys_manufacturer, &hide_bytes!(b"VMware, Inc."))
        || starts_with(sys_product, &hide_bytes!(b"VMware"))
        || equals(board_manufacturer, &hide_bytes!(b"VMware, Inc."));

    let hyperv = equals(sys_manufacturer, &hide_bytes!(b"Microsoft Corporation"))
        && equals(sys_product, &hide_bytes!(b"Virtual Machine"));

    let xen_vendor = equals(sys_manufacturer, &hide_bytes!(b"Xen"));
    let xen_bios = equals(bios_vendor, &hide_bytes!(b"Xen"));
    let xen_product = equals(sys_product, &hide_bytes!(b"HVM domU"));
    let xen = ((xen_bios || xen_vendor) && xen_product) || (xen_vendor && xen_bios);

    let parallels_sys = contains(sys_manufacturer, &hide_bytes!(b"Parallels"));
    let parallels_product = contains(sys_product, &hide_bytes!(b"Parallels"));
    let parallels_board = contains(board_manufacturer, &hide_bytes!(b"Parallels"))
        || contains(board_product, &hide_bytes!(b"Parallels"));
    let parallels = (parallels_sys && parallels_product)
        || (parallels_board && (parallels_sys || parallels_product));

    let bochs = equals(sys_manufacturer, &hide_bytes!(b"Bochs"))
        || equals(sys_product, &hide_bytes!(b"Bochs"));

    let kvm = equals_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"KVM"))
        || equals_ignore_ascii_case(sys_product, &hide_bytes!(b"KVM"));

    let openstack = starts_with_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"OpenStack"))
        || starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"OpenStack"));

    let ovirt = starts_with_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"oVirt"))
        || starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"oVirt"));

    let gce = starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"Google Compute Engine"))
        || (equals_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"Google"))
            && starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"Compute Engine")));

    let alibaba = starts_with_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"Alibaba Cloud"))
        || starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"Alibaba Cloud"));

    let digitalocean =
        starts_with_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"DigitalOcean"))
            || starts_with_ignore_ascii_case(sys_product, &hide_bytes!(b"DigitalOcean"));

    let amazon_ec2 = equals_ignore_ascii_case(sys_manufacturer, &hide_bytes!(b"Amazon EC2"))
        && !sys_product.is_empty()
        && !contains_ignore_ascii_case(sys_product, &hide_bytes!(b".metal"));

    virtualbox
        || qemu
        || vmware
        || hyperv
        || xen
        || parallels
        || bochs
        || kvm
        || openstack
        || ovirt
        || gce
        || alibaba
        || digitalocean
        || amazon_ec2
}

/// 是否解析到至少一个可用于判定的关键字段。
///
/// 除既有 System manufacturer/product、BIOS vendor/version 外，Type 1 序列号
/// 或完整的 Type 11 `vboxVer_`/`vboxRev_` 对也视为可判定输入。
#[poly]
fn has_key_fields(fields: &DmiFields<'_>) -> bool {
    !fields.system_manufacturer.is_empty()
        || !fields.system_product.is_empty()
        || !fields.bios_vendor.is_empty()
        || !fields.bios_version.is_empty()
        || !fields.system_serial.is_empty()
        || (fields.oem_vbox_version && fields.oem_vbox_revision)
}

/// 在 `[start, limit)` 中定位字符串表的双 NUL 终止符，返回终止符之后的偏移。
///
/// 未找到完整双 NUL、区间越界或不足 2 字节时返回 `None`。
#[poly]
fn string_table_end(data: &[u8], start: usize, limit: usize) -> Option<usize> {
    if start > limit || limit > data.len() {
        return None;
    }
    if start.checked_add(2)? > limit {
        return None;
    }
    let mut pos = start;
    while pos < limit - 1 {
        if data[pos] == 0 && data[pos + 1] == 0 {
            return Some(pos + 2);
        }
        pos += 1;
    }
    None
}

/// 按 1-based 索引从 SMBIOS 字符串表中取出原始字符串。
///
/// `string_end` 为 `string_table_end` 返回的终止符后偏移；索引 0、越界、
/// 空字符串或非法区间均返回 `None`。
#[poly]
fn table_string(data: &[u8], string_start: usize, string_end: usize, index: u8) -> Option<&[u8]> {
    if index == 0 || string_start > string_end || string_end > data.len() {
        return None;
    }
    if string_end - string_start < 2 {
        return None;
    }
    let term_start = string_end - 2;
    let target = usize::from(index);
    let mut pos = string_start;
    let mut current = 1usize;
    loop {
        let mut end = pos;
        while end < term_start && data[end] != 0 {
            end += 1;
        }
        if current == target {
            if end > pos {
                return Some(&data[pos..end]);
            }
            return None;
        }
        if end >= term_start {
            return None;
        }
        pos = end + 1;
        current += 1;
    }
}

/// 取出并裁剪指定索引的 SMBIOS 字符串字段；空字符串视为缺失。
#[poly]
fn string_field(data: &[u8], string_start: usize, string_end: usize, index: u8) -> Option<&[u8]> {
    let raw = table_string(data, string_start, string_end, index)?;
    let trimmed = trim_trailing(raw);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// 解析 `RawSMBIOSData` 并提取 BIOS / System / Baseboard 字段。
///
/// 校验 8 字节头中的 `DmiLength`、逐结构头长度与双 NUL 字符串表终止符；
/// 任何边界/截断/格式错误均返回 `None`，不 panic。
#[poly]
fn parse_raw_smbios(data: &[u8]) -> Option<DmiFields<'_>> {
    if data.len() < 8 {
        return None;
    }
    let dmi_length =
        usize::try_from(u32::from_le_bytes([data[4], data[5], data[6], data[7]])).ok()?;
    if dmi_length < 4 {
        return None;
    }
    let table_start = 8usize;
    let table_end = table_start.checked_add(dmi_length)?;
    if table_end > data.len() {
        return None;
    }

    let mut fields = DmiFields {
        bios_vendor: &[],
        bios_version: &[],
        system_manufacturer: &[],
        system_product: &[],
        system_serial: &[],
        board_manufacturer: &[],
        board_product: &[],
        oem_vbox_version: false,
        oem_vbox_revision: false,
    };
    let mut pos = table_start;
    while pos < table_end {
        if pos.checked_add(4)? > table_end {
            return None;
        }
        let structure_type = data[pos];
        let length = usize::from(data[pos + 1]);
        if length < 4 {
            return None;
        }
        let formatted_end = pos.checked_add(length)?;
        if formatted_end > table_end {
            return None;
        }
        let string_end = string_table_end(data, formatted_end, table_end)?;

        match structure_type {
            0 => {
                if length >= 5 && fields.bios_vendor.is_empty() {
                    fields.bios_vendor =
                        string_field(data, formatted_end, string_end, data[pos + 4]).unwrap_or(&[]);
                }
                if length >= 6 && fields.bios_version.is_empty() {
                    fields.bios_version =
                        string_field(data, formatted_end, string_end, data[pos + 5]).unwrap_or(&[]);
                }
            }
            1 => {
                if length >= 5 && fields.system_manufacturer.is_empty() {
                    fields.system_manufacturer =
                        string_field(data, formatted_end, string_end, data[pos + 4]).unwrap_or(&[]);
                }
                if length >= 6 && fields.system_product.is_empty() {
                    fields.system_product =
                        string_field(data, formatted_end, string_end, data[pos + 5]).unwrap_or(&[]);
                }
                if length >= 8 && fields.system_serial.is_empty() {
                    fields.system_serial =
                        string_field(data, formatted_end, string_end, data[pos + 7]).unwrap_or(&[]);
                }
            }
            2 => {
                if length >= 5 && fields.board_manufacturer.is_empty() {
                    fields.board_manufacturer =
                        string_field(data, formatted_end, string_end, data[pos + 4]).unwrap_or(&[]);
                }
                if length >= 6 && fields.board_product.is_empty() {
                    fields.board_product =
                        string_field(data, formatted_end, string_end, data[pos + 5]).unwrap_or(&[]);
                }
            }
            11 if length >= 5 => {
                let ver_prefix = hide_bytes!(b"vboxVer_");
                let rev_prefix = hide_bytes!(b"vboxRev_");
                fields.oem_vbox_version |=
                    string_table_has_prefix(data, formatted_end, string_end, &ver_prefix);
                fields.oem_vbox_revision |=
                    string_table_has_prefix(data, formatted_end, string_end, &rev_prefix);
            }
            _ => {}
        }

        pos = string_end;
    }
    Some(fields)
}

/// 解析 SMBIOS 数据并给出通过判定：`Some(true)` 为未命中，`Some(false)` 为命中。
///
/// 结构损坏、关键字段缺失或全部为空时返回 `None`。
#[poly]
fn evaluate_table(data: &[u8]) -> Option<bool> {
    let fields = parse_raw_smbios(data)?;
    if !has_key_fields(&fields) {
        return None;
    }
    Some(!classify(&fields))
}

/// 判断 `GetSystemFirmwareTable` 返回的表长度是否在保守上限内。
#[poly]
fn smbios_table_len_within_limit(len: usize) -> bool {
    len > 0 && len <= MAX_SMBIOS_TABLE_LEN
}

/// 通过 `kernel32!GetSystemFirmwareTable` 读取一次原始 SMBIOS 表。
///
/// 先查询所需大小，再分配并读取；符号解析失败、大小为 0、超过
/// [`MAX_SMBIOS_TABLE_LEN`]、分配失败或第二次调用返回 0 / 超出缓冲长度时返回
/// `None`。
#[poly]
fn read_smbios_table() -> Option<Vec<u8>> {
    let name_bytes = hide_bytes!(b"GetSystemFirmwareTable\0");
    let name = CStr::from_bytes_with_nul(&name_bytes).ok()?;
    // SAFETY: 函数指针类型与 kernel32!GetSystemFirmwareTable 的
    // `(DWORD, DWORD, PVOID, DWORD) -> DWORD` ABI 签名一致。
    let get_table: GetSystemFirmwareTableFn = unsafe { resolve_now(name) }?;

    // SAFETY: 空缓冲区、大小 0 是 API 文档允许的大小查询用法，不写入内存。
    let required = unsafe { get_table(PROVIDER_RSMB, 0, ptr::null_mut(), 0) };
    let required_len = usize::try_from(required).ok()?;
    if !smbios_table_len_within_limit(required_len) {
        return None;
    }
    let mut buffer: Vec<u8> = Vec::new();
    buffer.try_reserve_exact(required_len).ok()?;
    buffer.resize(required_len, 0);

    // SAFETY: `buffer` 已分配 `required_len` 字节可写内存且指针有效；
    // 传入的大小不超过缓冲区实际长度。
    let written = unsafe {
        get_table(
            PROVIDER_RSMB,
            0,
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

/// 读取 Windows SMBIOS 并匹配已知虚拟平台标识。
///
/// 返回 `Some(token)`：校验为 `true` 表示未命中虚拟平台标识（通过），
/// `false` 表示命中风险。API 解析失败、SMBIOS 数据损坏或没有任何关键字段
/// 时返回 `None`。
#[poly]
pub(super) fn dmi_fingerprint() -> Option<u64> {
    let buffer = read_smbios_table()?;
    evaluate_table(&buffer).map(crate::step_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use lib_unknown_opaque::verify;

    /// 构造经过尾部裁剪的 SMBIOS 字段并返回分类命中结果。
    #[poly]
    fn matches(
        system_manufacturer: &[u8],
        system_product: &[u8],
        bios_vendor: &[u8],
        bios_version: &[u8],
        board_manufacturer: &[u8],
        board_product: &[u8],
    ) -> bool {
        let fields = DmiFields {
            bios_vendor: trim_trailing(bios_vendor),
            bios_version: trim_trailing(bios_version),
            system_manufacturer: trim_trailing(system_manufacturer),
            system_product: trim_trailing(system_product),
            system_serial: &[],
            board_manufacturer: trim_trailing(board_manufacturer),
            board_product: trim_trailing(board_product),
            oem_vbox_version: false,
            oem_vbox_revision: false,
        };
        classify(&fields)
    }

    /// 构造带 Type 1 序列号与 Type 11 标记的 SMBIOS 字段并返回分类命中结果。
    #[allow(clippy::too_many_arguments)]
    #[poly]
    fn matches_extended(
        system_manufacturer: &[u8],
        system_product: &[u8],
        system_serial: &[u8],
        bios_vendor: &[u8],
        bios_version: &[u8],
        board_manufacturer: &[u8],
        board_product: &[u8],
        oem_vbox_version: bool,
        oem_vbox_revision: bool,
    ) -> bool {
        let fields = DmiFields {
            bios_vendor: trim_trailing(bios_vendor),
            bios_version: trim_trailing(bios_version),
            system_manufacturer: trim_trailing(system_manufacturer),
            system_product: trim_trailing(system_product),
            system_serial: trim_trailing(system_serial),
            board_manufacturer: trim_trailing(board_manufacturer),
            board_product: trim_trailing(board_product),
            oem_vbox_version,
            oem_vbox_revision,
        };
        classify(&fields)
    }

    /// 向 DMI 表追加一个结构：4 字节头、格式化区与以双 NUL 结尾的字符串表。
    #[poly]
    fn append_structure(
        table: &mut Vec<u8>,
        structure_type: u8,
        formatted: &[u8],
        strings: &[&[u8]],
    ) {
        table.push(structure_type);
        table.push((4 + formatted.len()) as u8);
        table.extend_from_slice(&[0, 0]);
        table.extend_from_slice(formatted);
        if strings.is_empty() {
            table.extend_from_slice(&[0, 0]);
        } else {
            for string in strings {
                table.extend_from_slice(string);
                table.push(0);
            }
            table.push(0);
        }
    }

    /// 用 8 字节 `RawSMBIOSData` 头包装 DMI 表。
    #[poly]
    fn raw_from_table(table: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0, 0, 0, 0]);
        raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
        raw.extend_from_slice(table);
        raw
    }

    /// 构造只包含单个结构的 `RawSMBIOSData`。
    #[poly]
    fn smbios_one(structure_type: u8, formatted: &[u8], strings: &[&[u8]]) -> Vec<u8> {
        let mut table = Vec::new();
        append_structure(&mut table, structure_type, formatted, strings);
        raw_from_table(&table)
    }

    /// VirtualBox、QEMU 与 VMware 标识精确匹配。
    #[test]
    fn classify_virtualbox_qemu_vmware() {
        assert!(matches(b"innotek GmbH", b"VirtualBox", b"", b"", b"", b""));
        assert!(matches(b"", b"", b"innotek GmbH", b"VirtualBox", b"", b""));
        assert!(matches(
            b"QEMU",
            b"Standard PC (i440FX + PIIX, 1996)",
            b"SeaBIOS",
            b"",
            b"",
            b""
        ));
        assert!(matches(b"", b"", b"QEMU", b"", b"", b""));
        assert!(matches(b"VMware, Inc.", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"VMware Virtual Platform", b"", b"", b"", b""));
        assert!(matches(b"", b"", b"", b"", b"VMware, Inc.", b""));
    }

    /// Hyper-V、Xen、Parallels 与 Bochs 组合规则命中。
    #[test]
    fn classify_hyperv_xen_parallels_bochs() {
        assert!(matches(
            b"Microsoft Corporation",
            b"Virtual Machine",
            b"",
            b"",
            b"",
            b""
        ));
        assert!(matches(b"Xen", b"HVM domU", b"", b"", b"", b""));
        assert!(matches(b"", b"HVM domU", b"Xen", b"", b"", b""));
        assert!(matches(b"Xen", b"", b"Xen", b"", b"", b""));
        assert!(matches(
            b"Parallels Software International Inc.",
            b"Parallels Virtual Platform",
            b"",
            b"",
            b"",
            b""
        ));
        assert!(matches(
            b"Parallels Software International Inc.",
            b"",
            b"",
            b"",
            b"",
            b"Parallels Virtual Machine"
        ));
        assert!(!matches(b"", b"", b"", b"", b"", b"Parallels"));
        assert!(matches(b"Bochs", b"", b"", b"", b"", b""));
    }

    /// 真机、空字段与不完整组合不应误判。
    #[test]
    fn classify_rejects_physical_and_partial() {
        assert!(!matches(
            b"LENOVO",
            b"ThinkPad X1 Carbon",
            b"LENOVO",
            b"N3HET00W",
            b"LENOVO",
            b""
        ));
        assert!(!matches(b"", b"", b"SeaBIOS", b"", b"", b""));
        assert!(!matches(b"QEMU", b"Other Product", b"", b"", b"", b""));
        assert!(!matches(b"Microsoft Corporation", b"", b"", b"", b"", b""));
        assert!(!matches(b"", b"Virtual Machine", b"", b"", b"", b""));
        assert!(!matches(b"Xen", b"other", b"", b"", b"", b""));
        assert!(!matches(b"Xen", b"", b"", b"", b"Xen", b""));
        assert!(!matches(
            b"Parallels",
            b"Physical Machine",
            b"",
            b"",
            b"",
            b""
        ));
        assert!(!matches(b"innotek", b"VirtualBox", b"", b"", b"", b""));
    }

    /// 合法 VirtualBox System 表解析字段并命中。
    #[test]
    fn parse_virtualbox_system_table() {
        let raw = smbios_one(1, &[1, 2], &[&b"innotek GmbH"[..], &b"VirtualBox"[..]]);
        let fields = parse_raw_smbios(&raw).expect("valid VirtualBox fixture");
        assert_eq!(fields.system_manufacturer, &b"innotek GmbH"[..]);
        assert_eq!(fields.system_product, &b"VirtualBox"[..]);
        assert_eq!(evaluate_table(&raw), Some(false));
    }

    /// BIOS 与 System 多个结构按顺序解析并保留各自字段。
    #[test]
    fn parse_multiple_structures() {
        let mut table = Vec::new();
        append_structure(
            &mut table,
            0,
            &[1, 2],
            &[&b"innotek GmbH"[..], &b"VirtualBox"[..]],
        );
        append_structure(
            &mut table,
            1,
            &[1, 2],
            &[&b"innotek GmbH"[..], &b"VirtualBox"[..]],
        );
        let raw = raw_from_table(&table);
        let fields = parse_raw_smbios(&raw).expect("valid multi-structure fixture");
        assert_eq!(fields.bios_vendor, &b"innotek GmbH"[..]);
        assert_eq!(fields.bios_version, &b"VirtualBox"[..]);
        assert_eq!(fields.system_manufacturer, &b"innotek GmbH"[..]);
        assert_eq!(fields.system_product, &b"VirtualBox"[..]);
        assert_eq!(evaluate_table(&raw), Some(false));
    }

    /// Type 2 Baseboard 字段可解析；仅 Baseboard 命中而无关键字段时返回 `None`。
    #[test]
    fn parse_baseboard_only_is_not_enough() {
        let raw = smbios_one(2, &[1, 0], &[&b"VMware, Inc."[..]]);
        let fields = parse_raw_smbios(&raw).expect("valid baseboard fixture");
        assert_eq!(fields.board_manufacturer, &b"VMware, Inc."[..]);
        assert_eq!(fields.board_product, &[][..]);
        assert_eq!(evaluate_table(&raw), None);
    }

    /// Hyper-V 与 VMware 夹具命中，真机夹具未命中。
    #[test]
    fn parse_hyperv_vmware_and_physical_tables() {
        let hyperv = smbios_one(
            1,
            &[1, 2],
            &[&b"Microsoft Corporation"[..], &b"Virtual Machine"[..]],
        );
        assert_eq!(evaluate_table(&hyperv), Some(false));
        let vmware = smbios_one(1, &[1, 2], &[&b"VMware, Inc."[..], &b"VMware7,1"[..]]);
        assert_eq!(evaluate_table(&vmware), Some(false));
        let physical = smbios_one(1, &[1, 2], &[&b"LENOVO"[..], &b"ThinkPad X1 Carbon"[..]]);
        assert_eq!(evaluate_table(&physical), Some(true));
    }

    /// 尾部空白被裁剪后再参与匹配。
    #[test]
    fn parse_trims_trailing_whitespace() {
        let raw = smbios_one(1, &[1, 2], &[&b"innotek GmbH  "[..], &b"VirtualBox \t"[..]]);
        let fields = parse_raw_smbios(&raw).expect("valid padded fixture");
        assert_eq!(fields.system_manufacturer, &b"innotek GmbH"[..]);
        assert_eq!(fields.system_product, &b"VirtualBox"[..]);
        assert_eq!(evaluate_table(&raw), Some(false));
    }

    /// 空字符串表、索引 0 与越界索引安全返回 `None`，不 panic。
    #[test]
    fn parse_empty_and_out_of_range_strings() {
        let empty = smbios_one(1, &[1, 2], &[]);
        assert_eq!(evaluate_table(&empty), None);
        let zero = smbios_one(1, &[0, 0], &[&b"ignored"[..]]);
        assert_eq!(evaluate_table(&zero), None);
        let out_of_range = smbios_one(1, &[5, 9], &[&b"only one"[..]]);
        assert_eq!(evaluate_table(&out_of_range), None);
    }

    /// 头部/结构长度异常、缺失双 NUL 与截断输入均返回 `None`，不 panic。
    #[test]
    fn parse_malformed_tables_return_none() {
        assert!(parse_raw_smbios(&[]).is_none());
        assert!(parse_raw_smbios(&[0; 7]).is_none());

        let mut short_dmi = vec![0u8; 8];
        short_dmi[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_raw_smbios(&short_dmi).is_none());

        let mut dmi_oob = vec![0u8; 8];
        dmi_oob[4..8].copy_from_slice(&0xFFFFu32.to_le_bytes());
        dmi_oob.extend_from_slice(&[1, 6, 0, 0, 1, 2, 0, 0]);
        assert!(parse_raw_smbios(&dmi_oob).is_none());

        let mut truncated = vec![0u8; 8];
        truncated[4..8].copy_from_slice(&6u32.to_le_bytes());
        truncated.extend_from_slice(&[1, 8, 0, 0, 1, 2]);
        assert!(parse_raw_smbios(&truncated).is_none());

        let mut no_terminator = Vec::new();
        no_terminator.extend_from_slice(&[1, 6, 0, 0, 1, 2]);
        no_terminator.extend_from_slice(b"innotek GmbH\0");
        let raw = raw_from_table(&no_terminator);
        assert!(parse_raw_smbios(&raw).is_none());

        let mut short_structure = Vec::new();
        short_structure.extend_from_slice(&[1, 3, 0, 0, 0, 0]);
        let raw = raw_from_table(&short_structure);
        assert!(parse_raw_smbios(&raw).is_none());

        let mut trailing = Vec::new();
        append_structure(
            &mut trailing,
            1,
            &[1, 2],
            &[&b"innotek GmbH"[..], &b"VirtualBox"[..]],
        );
        trailing.push(0);
        let raw = raw_from_table(&trailing);
        assert!(parse_raw_smbios(&raw).is_none());
    }

    /// 云平台高置信 DMI 标识命中。
    #[test]
    fn classify_cloud_platform_fixtures() {
        assert!(matches(b"KVM", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"KVM", b"", b"", b"", b""));
        assert!(matches(b"OpenStack", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"OpenStack Nova", b"", b"", b"", b""));
        assert!(matches(b"oVirt", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"oVirt Engine", b"", b"", b"", b""));
        assert!(matches(b"Alibaba Cloud", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"Alibaba Cloud ECS", b"", b"", b"", b""));
        assert!(matches(b"DigitalOcean", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"DigitalOcean Droplet", b"", b"", b"", b""));
        assert!(matches(b"Google", b"Compute Engine", b"", b"", b"", b""));
        assert!(matches(b"", b"Google Compute Engine", b"", b"", b"", b""));
        assert!(matches(b"Amazon EC2", b"c5.large", b"", b"", b"", b""));
    }

    /// 云平台前缀忽略 ASCII 大小写但必须锚定字段开头。
    #[test]
    fn classify_cloud_prefixes_require_anchored_values() {
        assert!(matches(b"openstack", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"OVIRT Engine", b"", b"", b"", b""));
        assert!(matches(b"alibaba cloud", b"", b"", b"", b"", b""));
        assert!(matches(b"", b"DIGITALOCEAN Droplet", b"", b"", b"", b""));
        assert!(matches(b"kvm", b"", b"", b"", b"", b""));
        assert!(!matches(
            b"LENOVO",
            b"KVM Laptop",
            b"LENOVO",
            b"N3HET00W",
            b"LENOVO",
            b""
        ));
        assert!(!matches(
            b"KVM Technologies",
            b"Desktop",
            b"",
            b"",
            b"",
            b""
        ));
        assert!(!matches(b"", b"Pro OpenStack", b"", b"", b"", b""));
        assert!(!matches(b"", b"Not oVirt", b"", b"", b"", b""));
        assert!(!matches(b"", b"Pro Alibaba Cloud", b"", b"", b"", b""));
        assert!(!matches(b"", b"Pro DigitalOcean", b"", b"", b"", b""));
        assert!(!matches(
            b"",
            b"Pro Google Compute Engine",
            b"",
            b"",
            b"",
            b""
        ));
    }

    /// Google Chromebook/Pixel 与 EC2 .metal/空产品名不应误判。
    #[test]
    fn classify_google_chromebook_and_ec2_rules() {
        assert!(!matches(b"Google", b"Chromebook", b"", b"", b"", b""));
        assert!(!matches(b"Google", b"Pixel", b"", b"", b"", b""));
        assert!(!matches(b"Google", b"", b"", b"", b"", b""));
        assert!(!matches(b"", b"Compute Engine", b"", b"", b"", b""));
        assert!(!matches(b"Amazon EC2", b"i3.metal", b"", b"", b"", b""));
        assert!(!matches(b"Amazon EC2", b"i3.METAL", b"", b"", b"", b""));
        assert!(!matches(b"Amazon EC2", b"", b"", b"", b"", b""));
        assert!(!matches(b"", b"Amazon EC2", b"", b"", b"", b""));
        assert!(matches(
            b"Amazon EC2",
            b"Other Vendor",
            b"Chipset Vendor",
            b"1.0",
            b"",
            b""
        ));
    }

    /// VirtualBox Type 1 序列号、Type 2 板卡组合与 Type 11 OEM 字符串均可命中。
    #[test]
    fn parse_virtualbox_extended_fields() {
        let mut type1 = Vec::new();
        type1.extend_from_slice(&[1, 2, 3, 4]);
        type1.extend_from_slice(&[0u8; 16]);
        type1.push(6);
        type1.push(0);
        type1.push(5);
        let raw = smbios_one(
            1,
            &type1,
            &[
                &b"innotek GmbH"[..],
                &b"VirtualBox"[..],
                &b"1.2"[..],
                &b"VirtualBox-6e2dd1d7"[..],
                &b"Virtual Machine"[..],
            ],
        );
        let fields = parse_raw_smbios(&raw).expect("valid Type 1 fixture");
        assert_eq!(fields.system_serial, &b"VirtualBox-6e2dd1d7"[..]);
        assert_eq!(evaluate_table(&raw), Some(false));

        // Type 1 序列号只与会命中的其它字段组合才判定；单独出现不误报。
        let raw_serial_only = smbios_one(
            1,
            &[1, 2, 3, 4],
            &[
                &b"Dell Inc."[..],
                &b"XPS"[..],
                &b"1.0"[..],
                &b"VirtualBox-6e2dd1d7"[..],
            ],
        );
        assert_eq!(evaluate_table(&raw_serial_only), Some(true));

        // 即便 System product 被改写，仍与 innotek 厂商组成序列号辅助命中。
        let raw_serial_partial = smbios_one(
            1,
            &[1, 2, 3, 4],
            &[
                &b"innotek GmbH"[..],
                &b"Spoofed"[..],
                &b"1.0"[..],
                &b"VirtualBox-6e2dd1d7"[..],
            ],
        );
        assert_eq!(evaluate_table(&raw_serial_partial), Some(false));

        let board = smbios_one(
            2,
            &[1, 2],
            &[&b"Oracle Corporation"[..], &b"VirtualBox"[..]],
        );
        assert_eq!(evaluate_table(&board), None);
        let mut table = Vec::new();
        append_structure(&mut table, 1, &[1, 2], &[&b"LENOVO"[..], &b"ThinkPad"[..]]);
        append_structure(
            &mut table,
            2,
            &[1, 2],
            &[&b"Oracle Corporation"[..], &b"VirtualBox"[..]],
        );
        let raw_board = raw_from_table(&table);
        assert_eq!(evaluate_table(&raw_board), Some(false));

        let raw_oem = smbios_one(11, &[2], &[&b"vboxVer_7.2.20"[..], &b"vboxRev_175154"[..]]);
        let fields = parse_raw_smbios(&raw_oem).expect("valid Type 11 fixture");
        assert!(fields.oem_vbox_version && fields.oem_vbox_revision);
        assert_eq!(evaluate_table(&raw_oem), Some(false));

        let raw_oem_partial = smbios_one(11, &[2], &[&b"vboxVer_7.2.20"[..], &b"other"[..]]);
        assert_eq!(evaluate_table(&raw_oem_partial), None);
    }

    /// Type 1 Serial 与 Type 11/T2 规则需满足边界，避免通用前缀或空后缀误报。
    #[test]
    fn classify_extended_virtualbox_rules_are_strict() {
        assert!(matches_extended(
            b"innotek GmbH",
            b"Spoofed",
            b"VirtualBox-6e2dd1d7",
            b"",
            b"",
            b"",
            b"",
            false,
            false
        ));
        assert!(!matches_extended(
            b"innotek GmbH",
            b"Spoofed",
            b"VirtualBox-",
            b"",
            b"",
            b"",
            b"",
            false,
            false
        ));
        assert!(matches_extended(
            b"LENOVO",
            b"ThinkPad",
            b"",
            b"LENOVO",
            b"N3HET00W",
            b"Oracle Corporation",
            b"VirtualBox",
            false,
            false
        ));
        assert!(!matches_extended(
            b"LENOVO",
            b"ThinkPad",
            b"",
            b"LENOVO",
            b"N3HET00W",
            b"Oracle Corporation",
            b"Other",
            false,
            false
        ));
        assert!(matches_extended(
            b"", b"", b"", b"", b"", b"", b"", true, true
        ));
        assert!(!matches_extended(
            b"", b"", b"", b"", b"", b"", b"", true, false
        ));
    }

    /// 表长度上限检查：0 与超过 16 MiB 的值被拒绝。
    #[test]
    fn table_len_limit_rejects_zero_and_oversized() {
        assert!(!smbios_table_len_within_limit(0));
        assert!(smbios_table_len_within_limit(1));
        assert!(smbios_table_len_within_limit(MAX_SMBIOS_TABLE_LEN));
        assert!(!smbios_table_len_within_limit(MAX_SMBIOS_TABLE_LEN + 1));
        assert!(!smbios_table_len_within_limit(usize::MAX));
    }

    /// 探针返回的令牌可被统一校验。
    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = dmi_fingerprint() {
            assert!(verify(token).is_ok());
        }
    }
}
