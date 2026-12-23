//! Linux / Android DMI 探针。
//!
//! 以只读、低权限方式读取 `/sys/class/dmi/id/` 下的 sysfs 文本字段，
//! 去除尾部 NUL / ASCII 空白 / 换行后与已知虚拟平台标识做精确匹配。
//! 读取失败或无法判定时返回 `None`，不把空字符串或读取失败当作命中。

use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;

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
    let qemu = equals(bios_vendor, &hide_bytes!(b"QEMU"))
        || (equals(sys_vendor, &hide_bytes!(b"QEMU"))
            && starts_with(product_name, &hide_bytes!(b"Standard PC")));

    let vmware = equals(sys_vendor, &hide_bytes!(b"VMware, Inc."))
        || starts_with(product_name, &hide_bytes!(b"VMware"))
        || equals(board_vendor, &hide_bytes!(b"VMware, Inc."));

    let hyperv = equals(sys_vendor, &hide_bytes!(b"Microsoft Corporation"))
        && equals(product_name, &hide_bytes!(b"Virtual Machine"));

    let xen_vendor = equals(sys_vendor, &hide_bytes!(b"Xen"));
    let xen_bios = equals(bios_vendor, &hide_bytes!(b"Xen"));
    let xen_product = equals(product_name, &hide_bytes!(b"HVM domU"));
    let xen = (xen_vendor && xen_product) || (xen_bios && xen_product) || (xen_vendor && xen_bios);

    let parallels_sys = contains(sys_vendor, &hide_bytes!(b"Parallels"));
    let parallels_product = contains(product_name, &hide_bytes!(b"Parallels"));
    let parallels_board = contains(board_vendor, &hide_bytes!(b"Parallels"));
    let parallels = (parallels_sys && parallels_product)
        || (parallels_board && (parallels_sys || parallels_product));

    let bochs =
        equals(sys_vendor, &hide_bytes!(b"Bochs")) || equals(product_name, &hide_bytes!(b"Bochs"));

    let kvm =
        equals(sys_vendor, &hide_bytes!(b"KVM")) || equals(product_name, &hide_bytes!(b"KVM"));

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

/// 从只读 sysfs 路径读取并裁剪单个 DMI 字段。
///
/// 返回 `None` 表示路径非法、文件不可读、内容为空或读取结果填满固定缓冲
/// （可能被截断）。
#[poly]
fn read_field<'a>(path: &[u8], buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let path = CStr::from_bytes_with_nul(path).ok()?;
    let len = fs::read_into(path, buf).ok()?;
    if len == 0 || len == buf.len() {
        return None;
    }
    let trimmed = trim_trailing(&buf[..len]);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// 读取 sysfs DMI 并匹配已知虚拟平台标识。
///
/// 返回 `Some(token)`：校验为 `true` 表示未命中虚拟平台标识（通过），
/// `false` 表示命中风险。至少一个关键字段（`sys_vendor`、`product_name`、
/// `bios_vendor`、`bios_version`）成功读取且非空时才会给出判定；全部关键
/// 字段读取失败或为空时返回 `None`（无法判定）。
#[poly]
pub(super) fn dmi_fingerprint() -> Option<u64> {
    let mut sys_vendor_buf = [0u8; FIELD_LIMIT];
    let mut product_name_buf = [0u8; FIELD_LIMIT];
    let mut bios_vendor_buf = [0u8; FIELD_LIMIT];
    let mut bios_version_buf = [0u8; FIELD_LIMIT];
    let mut board_vendor_buf = [0u8; FIELD_LIMIT];

    let sys_vendor = read_field(
        &hide_bytes!(b"/sys/class/dmi/id/sys_vendor\0"),
        &mut sys_vendor_buf,
    );
    let product_name = read_field(
        &hide_bytes!(b"/sys/class/dmi/id/product_name\0"),
        &mut product_name_buf,
    );
    let bios_vendor = read_field(
        &hide_bytes!(b"/sys/class/dmi/id/bios_vendor\0"),
        &mut bios_vendor_buf,
    );
    let bios_version = read_field(
        &hide_bytes!(b"/sys/class/dmi/id/bios_version\0"),
        &mut bios_version_buf,
    );
    let board_vendor = read_field(
        &hide_bytes!(b"/sys/class/dmi/id/board_vendor\0"),
        &mut board_vendor_buf,
    );

    // 关键字段全部不可读/为空时无法判定；仅读到非关键字段也不足以下结论。
    if sys_vendor.is_none()
        && product_name.is_none()
        && bios_vendor.is_none()
        && bios_version.is_none()
    {
        return None;
    }

    let fields = DmiFields {
        sys_vendor: sys_vendor.unwrap_or(&[]),
        product_name: product_name.unwrap_or(&[]),
        bios_vendor: bios_vendor.unwrap_or(&[]),
        bios_version: bios_version.unwrap_or(&[]),
        board_vendor: board_vendor.unwrap_or(&[]),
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
        assert!(!matches(b"kvm\n", b"", b"", b"", b""));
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

    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = dmi_fingerprint() {
            assert!(verify(token).is_ok());
        }
    }
}
