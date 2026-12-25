//! Linux / Android PCI sysfs 探针。
//!
//! 枚举 `/sys/bus/pci/devices/*` 下的设备目录，读取 `vendor` 与 `device`
//! 标识并匹配已知虚拟化厂商 / 设备组合；全程仅只读访问 sysfs，不依赖权限
//! 提升或外部命令。

use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;

/// VirtualBox 专属 PCI vendor ID。
const VENDOR_VIRTUALBOX: u16 = 0x80ee;

/// VMware 专属 PCI vendor ID。
const VENDOR_VMWARE: u16 = 0x15ad;

/// virtio 虚拟设备 PCI vendor ID。
const VENDOR_VIRTIO: u16 = 0x1af4;

/// Parallels 虚拟化 PCI vendor ID。
const VENDOR_PARALLELS: u16 = 0x1ab8;

/// QEMU / Bochs 仿真设备 PCI vendor ID。
const VENDOR_QEMU_BOCHS: u16 = 0x1234;

/// QEMU / Bochs VGA 设备 ID。
const DEVICE_QEMU_BOCHS_VGA: u16 = 0x1111;

/// Red Hat / QEMU 虚拟设备 PCI vendor ID。
const VENDOR_QEMU_REDHAT: u16 = 0x1b36;

/// 读取 `vendor` / `device` 时使用的定长缓冲区大小。
const ID_BUFFER_LEN: usize = 32;
/// 单次枚举的最大 PCI 设备目录数。
const MAX_PCI_DEVICES: usize = 4096;

/// 判断 PCI `vendor:device` 是否命中已知高置信虚拟设备。
///
/// 优先匹配虚拟化专属 vendor（VirtualBox、VMware、virtio、Parallels、
/// Red Hat/QEMU）；对可能与其他厂商共享的 QEMU/Bochs vendor，只匹配
/// 明确的 `0x1234:0x1111` 组合。
#[poly]
fn is_virtual_pci_device(vendor: u16, device: u16) -> bool {
    match vendor {
        VENDOR_VIRTUALBOX | VENDOR_VMWARE | VENDOR_VIRTIO | VENDOR_PARALLELS
        | VENDOR_QEMU_REDHAT => true,
        VENDOR_QEMU_BOCHS => device == DEVICE_QEMU_BOCHS_VGA,
        _ => false,
    }
}

/// 解析 sysfs 风格的十六进制 `u16` 文本（例如 `0x8086\n`）。
///
/// 允许首尾 ASCII 空白、可选的 `0x` / `0X` 前缀以及大写或小写十六进制
/// 数字；超过 4 位十六进制数字、空内容或非法字符均返回 `None`。
#[poly]
fn parse_hex_u16(bytes: &[u8]) -> Option<u16> {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }

    let mut digits = &bytes[start..end];
    if digits.len() >= 2 && digits[0] == b'0' && matches!(digits[1], b'x' | b'X') {
        digits = &digits[2..];
    }
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }

    let mut value = 0u16;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(u16::from(digit))?;
    }
    Some(value)
}

/// 从指定 sysfs 属性文件读取并解析十六进制 `u16` 标识。
///
/// 文件不可读、内容超长（填满缓冲）或格式非法时返回 `None`。
#[poly]
fn read_u16_hex(path: &fs::Path) -> Option<u16> {
    let mut buffer = [0u8; ID_BUFFER_LEN];
    let read = fs::read_into(path, &mut buffer).ok()?;
    if read == buffer.len() {
        return None;
    }
    parse_hex_u16(&buffer[..read])
}

/// 从指定 sysfs 根目录枚举 PCI 设备并匹配精确虚拟设备 ID。
///
/// 目录不可读、目录项读取错误、任一设备目录的 `vendor` / `device` 缺失、
/// 读取失败或格式非法时返回 `None`（无法判定，避免把不完整枚举当作通过）；
/// 没有解析出任何设备时同样返回 `None`。命中已知虚拟设备立即返回风险令牌
/// （校验为 `false`）；所有设备均成功解析且未命中时返回通过令牌（校验为
/// `true`）。
#[poly]
fn pci_virtual_device_in(root: &CStr) -> Option<u64> {
    let mut entries = fs::read_dir(root).ok()?;

    let vendor_bytes = hide_bytes!(b"vendor\0");
    let vendor_name = CStr::from_bytes_with_nul(&vendor_bytes).ok()?;
    let device_bytes = hide_bytes!(b"device\0");
    let device_name = CStr::from_bytes_with_nul(&device_bytes).ok()?;

    let mut saw_any_device = false;
    let mut scanned = 0usize;
    while let Some(entry) = entries.next() {
        let Ok(entry) = entry else {
            return None;
        };
        let name = entry.file_name().to_bytes();
        if name.is_empty() || name == &b"."[..] || name == &b".."[..] {
            continue;
        }
        scanned += 1;
        if scanned > MAX_PCI_DEVICES {
            return Some(crate::step_token(false));
        }

        let dir = entry.path();
        let vendor_path = dir.join(vendor_name);
        let vendor = read_u16_hex(vendor_path.as_path())?;
        let device_path = dir.join(device_name);
        let device = read_u16_hex(device_path.as_path())?;
        if vendor == 0 || vendor == 0xffff || device == 0 || device == 0xffff {
            return None;
        }

        saw_any_device = true;
        if is_virtual_pci_device(vendor, device) {
            return Some(crate::step_token(false));
        }
    }

    if saw_any_device {
        Some(crate::step_token(true))
    } else {
        None
    }
}

/// 枚举 sysfs PCI 设备并匹配精确虚拟设备 ID。
///
/// 返回 `Some(token)` 时，令牌校验为 `true` 表示未发现已知虚拟设备，
/// `false` 表示命中；目录不可读、任一设备属性读取/解析失败或没有任何设备
/// 成功解析出 `vendor` 与 `device` 时返回 `None`。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    let devices_bytes = hide_bytes!(b"/sys/bus/pci/devices\0");
    let root = CStr::from_bytes_with_nul(&devices_bytes).ok()?;
    pci_virtual_device_in(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use lib_unknown_opaque::verify;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};

    fn path_to_cstring(path: &Path) -> CString {
        CString::new(path.to_string_lossy().as_bytes()).expect("temp path contains no NUL")
    }

    /// 进程内唯一的临时 sysfs 根目录，析构时递归删除。
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_pci_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create temp PCI root");
            Self { path }
        }

        fn c_root(&self) -> CString {
            path_to_cstring(&self.path)
        }

        fn add_device(&self, name: &str, vendor: Option<&[u8]>, device: Option<&[u8]>) -> PathBuf {
            let dir = self.path.join(name);
            std::fs::create_dir_all(&dir).expect("create PCI device dir");
            if let Some(contents) = vendor {
                std::fs::write(dir.join("vendor"), contents).expect("write vendor file");
            }
            if let Some(contents) = device {
                std::fs::write(dir.join("device"), contents).expect("write device file");
            }
            dir
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// 各虚拟化专属 vendor 及 QEMU/Bochs 精确设备对均命中。
    #[test]
    fn pci_matcher_detects_known_virtual_devices() {
        assert!(is_virtual_pci_device(0x80ee, 0xbeef));
        assert!(is_virtual_pci_device(0x80ee, 0xcafe));
        assert!(is_virtual_pci_device(0x80ee, 0x0000));
        assert!(is_virtual_pci_device(0x15ad, 0x0740));
        assert!(is_virtual_pci_device(0x1af4, 0x1041));
        assert!(is_virtual_pci_device(0x1ab8, 0x0001));
        assert!(is_virtual_pci_device(0x1b36, 0x000d));
        assert!(is_virtual_pci_device(0x1234, 0x1111));
    }

    /// 普通厂商及未列入的 QEMU/Bochs 设备不得误判。
    #[test]
    fn pci_matcher_rejects_unrelated_devices() {
        assert!(!is_virtual_pci_device(0x1234, 0x0001));
        assert!(!is_virtual_pci_device(0x1234, 0xffff));
        assert!(!is_virtual_pci_device(0x8086, 0x1111));
        assert!(!is_virtual_pci_device(0x8086, 0x1234));
        assert!(!is_virtual_pci_device(0x1414, 0x0001));
        assert!(!is_virtual_pci_device(0x0000, 0x0000));
        assert!(!is_virtual_pci_device(0xffff, 0xffff));
    }

    /// 解析 sysfs 常见格式、大小写与空白变体。
    #[test]
    fn parse_hex_u16_accepts_sysfs_formats() {
        assert_eq!(parse_hex_u16(b"0x8086\n"), Some(0x8086));
        assert_eq!(parse_hex_u16(b"0x15ad\r\n"), Some(0x15ad));
        assert_eq!(parse_hex_u16(b"0X1AF4"), Some(0x1af4));
        assert_eq!(parse_hex_u16(b" 0x1b36 \n"), Some(0x1b36));
        assert_eq!(parse_hex_u16(b"80ee"), Some(0x80ee));
        assert_eq!(parse_hex_u16(b"0x0\n"), Some(0));
        assert_eq!(parse_hex_u16(b"0xffff\n"), Some(0xffff));
    }

    /// 解析非法或不完整内容时返回 `None` 而不 panic。
    #[test]
    fn parse_hex_u16_rejects_malformed_input() {
        assert_eq!(parse_hex_u16(b""), None);
        assert_eq!(parse_hex_u16(b" \n"), None);
        assert_eq!(parse_hex_u16(b"0x"), None);
        assert_eq!(parse_hex_u16(b"0x12345"), None);
        assert_eq!(parse_hex_u16(b"0x10000"), None);
        assert_eq!(parse_hex_u16(b"0xzzzz"), None);
        assert_eq!(parse_hex_u16(b"0x80 86"), None);
        assert_eq!(parse_hex_u16(b"0x-123"), None);
    }

    /// `read_u16_hex` 能读取文件内容，路径不存在时返回 `None`。
    #[test]
    fn read_u16_hex_reads_file_and_handles_missing_path() {
        assert_eq!(
            read_u16_hex(c"/nonexistent/lib-unknown-pci-vendor-id"),
            None
        );

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(std::format!(
            "lib_unknown_pci_vendor_{}_{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, b"0x15ad\n").expect("write temporary PCI id file");
        let c_path = path_to_cstring(&path);
        let parsed = read_u16_hex(c_path.as_c_str());
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed, Some(0x15ad));
    }

    /// 命中虚拟设备返回可校验的风险令牌（校验为 `false`）。
    #[test]
    fn pci_probe_reports_risk_for_virtual_device() {
        let root = TempRoot::new("hit");
        root.add_device("0000:00:01.0", Some(b"0x15ad\n"), Some(b"0x0740\n"));
        let token =
            pci_virtual_device_in(&root.c_root()).expect("virtual device should be decided");
        assert!(!verify(token).expect("token verifies").0);
    }

    /// 普通设备均解析成功且未命中时返回通过令牌（校验为 `true`）。
    #[test]
    fn pci_probe_passes_for_physical_devices() {
        let root = TempRoot::new("pass");
        root.add_device("0000:00:00.0", Some(b"0x8086\n"), Some(b"0x1234\n"));
        root.add_device("0000:00:02.0", Some(b"0x8086\n"), Some(b"0x9999\n"));
        let token = pci_virtual_device_in(&root.c_root()).expect("devices should be decided");
        assert!(verify(token).expect("token verifies").0);
    }

    /// 空目录、缺失属性、畸形内容与读取错误均返回 `None`。
    #[test]
    fn pci_probe_returns_none_when_undecidable() {
        let empty = TempRoot::new("empty");
        assert!(pci_virtual_device_in(&empty.c_root()).is_none());

        let missing = TempRoot::new("missing");
        missing.add_device("0000:00:00.0", None, Some(b"0x1234\n"));
        assert!(pci_virtual_device_in(&missing.c_root()).is_none());

        let missing_device = TempRoot::new("missing_device");
        missing_device.add_device("0000:00:00.0", Some(b"0x8086\n"), None);
        assert!(pci_virtual_device_in(&missing_device.c_root()).is_none());

        let malformed = TempRoot::new("malformed");
        malformed.add_device("0000:00:00.0", Some(b"0xzzzz\n"), Some(b"0x1234\n"));
        assert!(pci_virtual_device_in(&malformed.c_root()).is_none());

        let oversized = TempRoot::new("oversized");
        oversized.add_device(
            "0000:00:00.0",
            Some(&[b'0'; ID_BUFFER_LEN]),
            Some(b"0x1234\n"),
        );
        assert!(pci_virtual_device_in(&oversized.c_root()).is_none());

        let mixed = TempRoot::new("mixed");
        mixed.add_device("0000:00:00.0", Some(b"0x8086\n"), Some(b"0x1234\n"));
        mixed.add_device("0000:00:01.0", None, Some(b"0x1234\n"));
        assert!(pci_virtual_device_in(&mixed.c_root()).is_none());

        let read_error = TempRoot::new("read_error");
        let dir = read_error.add_device("0000:00:00.0", None, Some(b"0x1234\n"));
        std::fs::create_dir(dir.join("vendor")).expect("create vendor directory");
        assert!(pci_virtual_device_in(&read_error.c_root()).is_none());

        assert!(pci_virtual_device_in(c"/nonexistent/lib-unknown-pci-root").is_none());
    }

    /// 当前环境可判定时，返回的令牌必须能通过校验。
    #[test]
    fn pci_virtual_device_token_verifies_when_present() {
        if let Some(token) = pci_virtual_device() {
            assert!(verify(token).is_ok());
        }
    }
}
