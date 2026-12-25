//! Linux / Android DMI 探针。
//!
//! 以只读、低权限方式读取 `/sys/class/dmi/id/` 下的 sysfs 文本字段，
//! 去除尾部 NUL / ASCII 空白 / 换行后与已知虚拟平台标识做精确匹配。
//!
//! 关键字段（`sys_vendor`、`product_name`、`bios_vendor`、`bios_version`）
//! 与辅助字段 `board_vendor` 缺失、为空或仅含空白时按空值参与匹配；任一
//! 字段出现非 `NotFound` 读取错误或可能被截断时无法判定，返回 `None`。
//! 至少一个关键字段成功读取且非空时才给出判定，否则返回 `None`；不把
//! 空字符串或读取失败当作命中或通过。

use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;
use lib_unknown_sys::io::ErrorKind;

/// 单个 DMI 字段的固定读取缓冲上限（字节）。
///
/// 内容填满缓冲即视为可能被截断，保守地不参与判定。
const FIELD_LIMIT: usize = 256;

/// 已裁剪的 DMI 字段集合。
struct DmiFields<'a> {
    /// `/sys/class/dmi/id/sys_vendor`
    sys_vendor: &'a [u8],
    /// `/sys/class/dmi/id/product_name`
    product_name: &'a [u8],
    /// `/sys/class/dmi/id/bios_vendor`
    bios_vendor: &'a [u8],
    /// `/sys/class/dmi/id/bios_version`
    bios_version: &'a [u8],
    /// `/sys/class/dmi/id/board_vendor`
    board_vendor: &'a [u8],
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

/// 判定 DMI 字段是否命中已知虚拟平台的高置信标识组合。
///
/// 返回 `true` 表示发现虚拟平台固件/厂商特征，`false` 表示未命中。
/// 所有规则均为精确匹配或限定前缀/组合匹配，不使用通用子串。
#[poly]
fn classify(fields: &DmiFields<'_>) -> bool {
    let sys_vendor = fields.sys_vendor;
    let product_name = fields.product_name;
    let bios_vendor = fields.bios_vendor;
    let bios_version = fields.bios_version;
    let board_vendor = fields.board_vendor;

    let virtualbox = (equals(sys_vendor, &hide_bytes!(b"innotek GmbH"))
        && equals(product_name, &hide_bytes!(b"VirtualBox")))
        || (equals(bios_vendor, &hide_bytes!(b"innotek GmbH"))
            && equals(bios_version, &hide_bytes!(b"VirtualBox")));

    // 单独的 SeaBIOS 在真机上也常见，不作为虚拟化证据。
    let qemu = equals_ignore_ascii_case(bios_vendor, &hide_bytes!(b"QEMU"))
        || equals_ignore_ascii_case(board_vendor, &hide_bytes!(b"QEMU"))
        || (equals_ignore_ascii_case(sys_vendor, &hide_bytes!(b"QEMU"))
            && starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"Standard PC")));

    let vmware = equals(sys_vendor, &hide_bytes!(b"VMware, Inc."))
        || starts_with(product_name, &hide_bytes!(b"VMware"))
        || equals(board_vendor, &hide_bytes!(b"VMware, Inc."));

    let hyperv = equals(sys_vendor, &hide_bytes!(b"Microsoft Corporation"))
        && equals(product_name, &hide_bytes!(b"Virtual Machine"));

    let xen_vendor = equals(sys_vendor, &hide_bytes!(b"Xen"));
    let xen_bios = equals(bios_vendor, &hide_bytes!(b"Xen"));
    let xen_product = equals(product_name, &hide_bytes!(b"HVM domU"));
    let xen = ((xen_bios || xen_vendor) && xen_product) || (xen_vendor && xen_bios);

    let parallels_sys = contains(sys_vendor, &hide_bytes!(b"Parallels"));
    let parallels_product = contains(product_name, &hide_bytes!(b"Parallels"));
    let parallels_board = contains(board_vendor, &hide_bytes!(b"Parallels"));
    let parallels = (parallels_sys && parallels_product)
        || (parallels_board && (parallels_sys || parallels_product));

    let bochs =
        equals(sys_vendor, &hide_bytes!(b"Bochs")) || equals(product_name, &hide_bytes!(b"Bochs"));

    let kvm = equals_ignore_ascii_case(sys_vendor, &hide_bytes!(b"KVM"))
        || equals_ignore_ascii_case(product_name, &hide_bytes!(b"KVM"));

    let openstack = starts_with_ignore_ascii_case(sys_vendor, &hide_bytes!(b"OpenStack"))
        || starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"OpenStack"));

    let ovirt = starts_with_ignore_ascii_case(sys_vendor, &hide_bytes!(b"oVirt"))
        || starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"oVirt"));

    let gce = starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"Google Compute Engine"))
        || (equals_ignore_ascii_case(sys_vendor, &hide_bytes!(b"Google"))
            && starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"Compute Engine")));

    let alibaba = starts_with_ignore_ascii_case(sys_vendor, &hide_bytes!(b"Alibaba Cloud"))
        || starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"Alibaba Cloud"));

    let digitalocean = starts_with_ignore_ascii_case(sys_vendor, &hide_bytes!(b"DigitalOcean"))
        || starts_with_ignore_ascii_case(product_name, &hide_bytes!(b"DigitalOcean"));

    let amazon_ec2 = equals_ignore_ascii_case(sys_vendor, &hide_bytes!(b"Amazon EC2"))
        && !product_name.is_empty()
        && !contains_ignore_ascii_case(product_name, &hide_bytes!(b".metal"));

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

/// 单个 DMI 字段的读取结果。
#[derive(Debug, PartialEq, Eq)]
enum FieldRead<'a> {
    /// 成功读取并裁剪尾部 NUL / ASCII 空白后得到的非空内容。
    Value(&'a [u8]),
    /// 文件不存在、内容为空或仅含空白 / NUL：按空字段参与匹配。
    Empty,
    /// 路径非法、非 `NotFound` 读取错误，或填充固定缓冲可能被截断：无法判定。
    Error,
}

/// 从只读 sysfs 路径读取并裁剪单个 DMI 字段。
///
/// - 文件不存在（`NotFound`）、内容为空或裁剪后为空：返回 [`FieldRead::Empty`]；
/// - 成功读取且为非空内容：返回 [`FieldRead::Value`]；
/// - 路径非法、权限不足或其他非 `NotFound` 读取错误、读取长度填满缓冲
///   （可能被截断）：返回 [`FieldRead::Error`]，调用方按无法判定处理。
#[poly]
fn read_field<'a>(path: &[u8], buf: &'a mut [u8]) -> FieldRead<'a> {
    let Ok(path) = CStr::from_bytes_with_nul(path) else {
        return FieldRead::Error;
    };
    let len = match fs::read_into(path, buf) {
        Ok(len) => len,
        Err(error) if error.kind() == ErrorKind::NotFound => return FieldRead::Empty,
        Err(_) => return FieldRead::Error,
    };
    let content_limit = buf.len().saturating_sub(1);
    if len > content_limit {
        return FieldRead::Error;
    }
    let trimmed = trim_trailing(&buf[..len]);
    if trimmed.is_empty() {
        FieldRead::Empty
    } else {
        FieldRead::Value(trimmed)
    }
}

/// 读取 sysfs DMI 并匹配已知虚拟平台标识。
///
/// 返回 `Some(token)`：校验为 `true` 表示未命中虚拟平台标识（通过），
/// `false` 表示命中风险。
///
/// - 关键字段（`sys_vendor`、`product_name`、`bios_vendor`、`bios_version`）
///   出现非 `NotFound` 读取错误或可能被截断时返回 `None`（无法判定）；
/// - 缺失或空的关键字段按空值参与匹配；
/// - 辅助字段 `board_vendor` 读取失败时忽略并按空值处理；
/// - 至少一个关键字段成功读取且非空时才给出判定，仅 `board_vendor` 可读或
///   全部关键字段缺失 / 为空时返回 `None`。
#[poly]
pub(super) fn dmi_fingerprint() -> Option<u64> {
    let mut sys_vendor_buf = [0u8; FIELD_LIMIT + 1];
    let mut product_name_buf = [0u8; FIELD_LIMIT + 1];
    let mut bios_vendor_buf = [0u8; FIELD_LIMIT + 1];
    let mut bios_version_buf = [0u8; FIELD_LIMIT + 1];
    let mut board_vendor_buf = [0u8; FIELD_LIMIT + 1];

    let mut saw_key_value = false;

    let sys_vendor = match read_field(
        &hide_bytes!(b"/sys/class/dmi/id/sys_vendor\0"),
        &mut sys_vendor_buf,
    ) {
        FieldRead::Value(value) => {
            saw_key_value = true;
            value
        }
        FieldRead::Empty => &[],
        FieldRead::Error => return None,
    };
    let product_name = match read_field(
        &hide_bytes!(b"/sys/class/dmi/id/product_name\0"),
        &mut product_name_buf,
    ) {
        FieldRead::Value(value) => {
            saw_key_value = true;
            value
        }
        FieldRead::Empty => &[],
        FieldRead::Error => return None,
    };
    let bios_vendor = match read_field(
        &hide_bytes!(b"/sys/class/dmi/id/bios_vendor\0"),
        &mut bios_vendor_buf,
    ) {
        FieldRead::Value(value) => {
            saw_key_value = true;
            value
        }
        FieldRead::Empty => &[],
        FieldRead::Error => return None,
    };
    let bios_version = match read_field(
        &hide_bytes!(b"/sys/class/dmi/id/bios_version\0"),
        &mut bios_version_buf,
    ) {
        FieldRead::Value(value) => {
            saw_key_value = true;
            value
        }
        FieldRead::Empty => &[],
        FieldRead::Error => return None,
    };
    let board_vendor = match read_field(
        &hide_bytes!(b"/sys/class/dmi/id/board_vendor\0"),
        &mut board_vendor_buf,
    ) {
        FieldRead::Value(value) => value,
        FieldRead::Empty => &[],
        FieldRead::Error => return None,
    };

    // 关键字段全部不可读/为空时无法判定；仅读到非关键字段也不足以下结论。
    if !saw_key_value {
        return None;
    }

    let fields = DmiFields {
        sys_vendor,
        product_name,
        bios_vendor,
        bios_version,
        board_vendor,
    };

    Some(crate::step_token(!classify(&fields)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// 构造经过尾部裁剪的 DMI 夹具并返回匹配结果。
    fn matches(
        sys_vendor: &[u8],
        product_name: &[u8],
        bios_vendor: &[u8],
        bios_version: &[u8],
        board_vendor: &[u8],
    ) -> bool {
        let fields = DmiFields {
            sys_vendor: trim_trailing(sys_vendor),
            product_name: trim_trailing(product_name),
            bios_vendor: trim_trailing(bios_vendor),
            bios_version: trim_trailing(bios_version),
            board_vendor: trim_trailing(board_vendor),
        };
        classify(&fields)
    }

    #[test]
    fn virtualbox_fixture_matches() {
        assert!(matches(b"innotek GmbH\n", b"VirtualBox\0", b"", b"", b""));
        assert!(matches(
            b"",
            b"",
            b"innotek GmbH\r\n",
            b"VirtualBox \n",
            b""
        ));
    }

    #[test]
    fn qemu_fixture_matches_but_seabios_alone_does_not() {
        assert!(matches(
            b"QEMU\n",
            b"Standard PC (i440FX + PIIX, 1996)\n",
            b"SeaBIOS\n",
            b"",
            b""
        ));
        assert!(matches(b"", b"", b"QEMU\0", b"", b""));
        assert!(!matches(b"", b"", b"SeaBIOS\n", b"", b""));
        assert!(!matches(b"QEMU\n", b"Other Product\n", b"", b"", b""));
    }

    #[test]
    fn vmware_fixture_matches() {
        assert!(matches(b"VMware, Inc.\n", b"", b"", b"", b""));
        assert!(matches(b"", b"VMware Virtual Platform\n", b"", b"", b""));
        assert!(matches(b"", b"", b"", b"", b"VMware, Inc.\n"));
    }

    #[test]
    fn hyperv_fixture_requires_combination() {
        assert!(matches(
            b"Microsoft Corporation\n",
            b"Virtual Machine\n",
            b"",
            b"",
            b""
        ));
        assert!(!matches(b"Microsoft Corporation\n", b"", b"", b"", b""));
        assert!(!matches(b"", b"Virtual Machine\n", b"", b"", b""));
    }

    #[test]
    fn xen_fixture_matches() {
        assert!(matches(b"Xen\n", b"HVM domU\n", b"", b"", b""));
        assert!(matches(b"Xen\n", b"", b"Xen\n", b"", b""));
        assert!(!matches(b"Xen\n", b"other\n", b"", b"", b""));
    }

    #[test]
    fn parallels_and_bochs_fixtures_match() {
        assert!(matches(
            b"Parallels Software International Inc.\n",
            b"Parallels Virtual Platform\n",
            b"",
            b"",
            b""
        ));
        assert!(!matches(
            b"Parallels\n",
            b"Physical Machine\n",
            b"",
            b"",
            b""
        ));
        assert!(matches(b"Bochs\n", b"", b"", b"", b""));
        assert!(matches(b"", b"Bochs\n", b"", b"", b""));
    }

    #[test]
    fn physical_empty_and_truncated_fixtures_do_not_match() {
        assert!(!matches(
            b"LENOVO\n",
            b"ThinkPad X1 Carbon\n",
            b"LENOVO\n",
            b"N3HET00W\n",
            b"LENOVO\n"
        ));
        assert!(!matches(b"", b"", b"", b"", b""));
        assert!(!matches(
            b"Microsoft Corporation\n",
            b"Virtual Mach\n",
            b"",
            b"",
            b""
        ));
        assert!(!matches(b"innotek\n", b"VirtualBox\n", b"", b"", b""));
    }

    #[test]
    fn cloud_platform_fixtures_match() {
        assert!(matches(b"KVM\n", b"", b"", b"", b""));
        assert!(matches(b"", b"KVM\n", b"", b"", b""));
        assert!(matches(b"OpenStack\n", b"", b"", b"", b""));
        assert!(matches(b"", b"OpenStack Nova\n", b"", b"", b""));
        assert!(matches(b"oVirt\n", b"", b"", b"", b""));
        assert!(matches(b"", b"oVirt Engine\n", b"", b"", b""));
        assert!(matches(b"Alibaba Cloud\n", b"", b"", b"", b""));
        assert!(matches(b"", b"Alibaba Cloud ECS\n", b"", b"", b""));
        assert!(matches(b"DigitalOcean\n", b"", b"", b"", b""));
        assert!(matches(b"", b"DigitalOcean Droplet\n", b"", b"", b""));
        assert!(matches(b"Google\n", b"Compute Engine\n", b"", b"", b""));
        assert!(matches(b"", b"Google Compute Engine\n", b"", b"", b""));
        assert!(matches(b"Amazon EC2\n", b"c5.large\n", b"", b"", b""));
    }

    #[test]
    fn cloud_prefixes_require_anchored_values() {
        assert!(matches(b"openstack\n", b"", b"", b"", b""));
        assert!(matches(b"", b"OVIRT Engine\n", b"", b"", b""));
        assert!(matches(b"alibaba cloud\n", b"", b"", b"", b""));
        assert!(matches(b"", b"DIGITALOCEAN Droplet\n", b"", b"", b""));
        assert!(matches(b"kvm\n", b"", b"", b"", b""));
        assert!(!matches(
            b"LENOVO\n",
            b"KVM Laptop\n",
            b"LENOVO\n",
            b"N3HET00W\n",
            b"LENOVO\n"
        ));
        assert!(!matches(b"KVM Technologies\n", b"Desktop\n", b"", b"", b""));
        assert!(!matches(b"", b"Pro OpenStack\n", b"", b"", b""));
        assert!(!matches(b"", b"Not oVirt\n", b"", b"", b""));
        assert!(!matches(b"", b"Pro Alibaba Cloud\n", b"", b"", b""));
        assert!(!matches(b"", b"Pro DigitalOcean\n", b"", b"", b""));
        assert!(!matches(b"", b"Pro Google Compute Engine\n", b"", b"", b""));
    }

    #[test]
    fn google_chromebook_and_ec2_rules_are_precise() {
        assert!(!matches(b"Google\n", b"Chromebook\n", b"", b"", b""));
        assert!(!matches(b"Google\n", b"Pixel\n", b"", b"", b""));
        assert!(!matches(b"Google\n", b"", b"", b"", b""));
        assert!(!matches(b"", b"Compute Engine\n", b"", b"", b""));
        assert!(!matches(b"Amazon EC2\n", b"i3.metal\n", b"", b"", b""));
        assert!(!matches(b"Amazon EC2\n", b"i3.METAL\n", b"", b"", b""));
        assert!(!matches(b"Amazon EC2\n", b"", b"", b"", b""));
        assert!(!matches(b"", b"Amazon EC2\n", b"", b"", b""));
        assert!(matches(
            b"Amazon EC2\n",
            b"Other Vendor\n",
            b"Chipset Vendor\n",
            b"1.0\n",
            b""
        ));
    }

    /// 临时文件/目录辅助，析构时清理。
    struct TempEntry {
        path: std::path::PathBuf,
        is_dir: bool,
    }

    impl TempEntry {
        fn file(tag: &str, contents: &[u8]) -> Self {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_dmi_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).expect("write temp DMI file");
            Self {
                path,
                is_dir: false,
            }
        }

        fn dir(tag: &str) -> Self {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_dmi_dir_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create temp DMI dir");
            Self { path, is_dir: true }
        }

        fn nul_terminated(&self) -> std::vec::Vec<u8> {
            let mut bytes = self.path.to_string_lossy().as_bytes().to_vec();
            bytes.push(0);
            bytes
        }
    }

    impl Drop for TempEntry {
        fn drop(&mut self) {
            if self.is_dir {
                let _ = std::fs::remove_dir_all(&self.path);
            } else {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    #[test]
    fn read_field_classifies_missing_and_empty_as_empty() {
        let mut buf = [0u8; FIELD_LIMIT];
        assert_eq!(
            read_field(b"/nonexistent/lib-unknown-dmi-field\0", &mut buf),
            FieldRead::Empty
        );

        let empty = TempEntry::file("empty", b"");
        assert_eq!(
            read_field(&empty.nul_terminated(), &mut buf),
            FieldRead::Empty
        );

        let blank = TempEntry::file("blank", b" \t\r\n\0\0");
        assert_eq!(
            read_field(&blank.nul_terminated(), &mut buf),
            FieldRead::Empty
        );
    }

    #[test]
    fn read_field_trims_value_and_rejects_truncation_and_errors() {
        let mut buf = [0u8; FIELD_LIMIT];
        let normal = TempEntry::file("normal", b"LENOVO\n\0");
        assert_eq!(
            read_field(&normal.nul_terminated(), &mut buf),
            FieldRead::Value(&b"LENOVO"[..])
        );

        let near_limit = TempEntry::file("near_limit", &[b'A'; FIELD_LIMIT - 1]);
        assert_eq!(
            read_field(&near_limit.nul_terminated(), &mut buf),
            FieldRead::Value(&[b'A'; FIELD_LIMIT - 1][..])
        );

        let full = TempEntry::file("full", &[b'A'; FIELD_LIMIT]);
        assert_eq!(
            read_field(&full.nul_terminated(), &mut buf),
            FieldRead::Error
        );

        let dir = TempEntry::dir("read_error");
        assert_eq!(
            read_field(&dir.nul_terminated(), &mut buf),
            FieldRead::Error
        );

        // 路径缺少结尾 NUL 或含内部 NUL 均按错误处理。
        assert_eq!(
            read_field(b"/sys/class/dmi/id/sys_vendor", &mut buf),
            FieldRead::Error
        );
        assert_eq!(
            read_field(b"/sys/class/dmi/id/\0sys_vendor\0", &mut buf),
            FieldRead::Error
        );
    }

    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = dmi_fingerprint() {
            assert!(verify(token).is_ok());
        }
    }
}
