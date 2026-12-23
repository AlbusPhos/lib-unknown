//! AArch64 Linux/Android 设备树 hypervisor 探针。
//!
//! 以只读、低权限方式读取 `/proc/device-tree/hypervisor/compatible` 与
//! `/proc/device-tree/compatible`，不依赖外部命令、root 权限或额外依赖：
//!
//! - `/proc/device-tree/hypervisor/compatible` 去除尾部 NUL / ASCII 空白后
//!   非空，说明内核对 hypervisor 节点有描述，视为命中风险。
//! - `/proc/device-tree/compatible` 是按 NUL 分隔的 compatible 字符串列表，
//!   仅在拆出的完整条目精确等于 `linux,dummy-virt` 或
//!   `apple,virtualization-generic-platform` 时视为命中风险；不做任意子串
//!   匹配，避免普通板卡名称含 `virt` 时误报。
//!
//! 空内容或仅含 NUL / ASCII 空白的文件按没有可读证据处理；两个文件均不可读
//! 或不存在时返回 `None`。

use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::fs;

/// 去除字节串尾部的 NUL 与 ASCII 空白。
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

/// 判断 hypervisor 节点的 `compatible` 文件是否包含有效内容。
///
/// 去除尾部 NUL 与 ASCII 空白后仍有内容时返回 `true`，表示内核对
/// hypervisor 节点提供了描述；空内容或仅含 NUL / ASCII 空白时返回 `false`。
#[poly]
fn hypervisor_node_has_content(bytes: &[u8]) -> bool {
    !trim_trailing(bytes).is_empty()
}

/// 判断 NUL 分隔的 `compatible` 列表是否精确包含已知虚拟平台条目。
///
/// 仅当按 NUL 拆分后的完整条目等于 `linux,dummy-virt` 或
/// `apple,virtualization-generic-platform` 时返回 `true`；不做子串匹配，
/// 因此名称仅含 `virt` 的普通板卡不会命中，空输入返回 `false`。
#[poly]
fn compatible_has_virtual_platform(bytes: &[u8]) -> bool {
    let dummy_virt = hide_bytes!(b"linux,dummy-virt");
    let apple_virt = hide_bytes!(b"apple,virtualization-generic-platform");

    bytes
        .split(|&byte| byte == 0)
        .any(|entry| entry == &dummy_virt[..] || entry == &apple_virt[..])
}

/// 判断 `compatible` 文件是否包含至少一个非空条目。
///
/// 按 NUL 拆分后忽略空条目与仅含 ASCII 空白的条目；空文件、全 NUL 或仅
/// 空白内容返回 `false`，视为没有可用证据。
#[poly]
fn compatible_has_entries(bytes: &[u8]) -> bool {
    bytes
        .split(|&byte| byte == 0)
        .any(|entry| !trim_trailing(entry).is_empty())
}

/// 从 `/proc/device-tree` 只读读取完整文件内容。
///
/// `path` 必须是以 NUL 结尾的字节串；路径非法或读取失败时返回 `None`。
/// 这里完整读取内容而非使用定长截断读取，避免截断边界导致误判。
#[poly]
fn read_dt_file(path: &[u8]) -> Option<Vec<u8>> {
    let path = CStr::from_bytes_with_nul(path).ok()?;
    fs::read(path).ok()
}

/// 检查 AArch64 Linux/Android 设备树是否暴露 hypervisor 节点或虚拟平台标识。
///
/// 只读探测 `/proc/device-tree/hypervisor/compatible` 与
/// `/proc/device-tree/compatible`，无需特权，也不调用外部命令。
///
/// 判定规则：
///
/// - `/proc/device-tree/hypervisor/compatible` 可读且去除尾部 NUL / ASCII
///   空白后非空：内核对 hypervisor 节点有描述，返回风险令牌（校验为
///   `false`）。
/// - `/proc/device-tree/compatible` 可按 NUL 拆分为至少一个非空条目，且
///   其中完整条目精确等于 `linux,dummy-virt` 或
///   `apple,virtualization-generic-platform`：返回风险令牌（校验为 `false`）。
/// - 至少一个文件包含可用内容且未命中风险：返回通过令牌（校验为 `true`）。
/// - 两个文件均不可读、不存在，或内容为空 / 仅 NUL 与 ASCII 空白：返回
///   `None`。
///
/// 文件缺失、权限不足或读取错误不会导致 panic；空内容与没有有效条目的
/// 内容按「没有可读证据」处理。`/proc/device-tree` 不存在时（例如 x86
/// Linux 或未挂载设备树的容器）返回 `None`。
#[poly]
pub(super) fn arm64_dt_hypervisor() -> Option<u64> {
    let hypervisor_path = hide_bytes!(b"/proc/device-tree/hypervisor/compatible\0");
    if read_dt_file(&hypervisor_path)
        .as_deref()
        .is_some_and(hypervisor_node_has_content)
    {
        return Some(crate::step_token(false));
    }

    let compatible_path = hide_bytes!(b"/proc/device-tree/compatible\0");
    let compatible = read_dt_file(&compatible_path)?;

    if compatible_has_virtual_platform(&compatible) {
        return Some(crate::step_token(false));
    }

    if compatible_has_entries(&compatible) {
        Some(crate::step_token(true))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn hypervisor_node_non_empty_content_is_risk() {
        assert!(hypervisor_node_has_content(b"linux,kvm"));
        assert!(hypervisor_node_has_content(b"linux,kvm\0"));
        assert!(hypervisor_node_has_content(
            b"apple,virtualization-generic-platform\0"
        ));
        assert!(hypervisor_node_has_content(b"linux,kvm\0 \t\r\n"));
    }

    #[test]
    fn hypervisor_node_empty_or_blank_is_not_content() {
        assert!(!hypervisor_node_has_content(b""));
        assert!(!hypervisor_node_has_content(b"\0"));
        assert!(!hypervisor_node_has_content(b"\0\0"));
        assert!(!hypervisor_node_has_content(b" \t\r\n\0"));
    }

    #[test]
    fn compatible_exact_virtual_entries_match() {
        assert!(compatible_has_virtual_platform(b"linux,dummy-virt"));
        assert!(compatible_has_virtual_platform(b"linux,dummy-virt\0"));
        assert!(compatible_has_virtual_platform(
            b"vendor,board\0linux,dummy-virt\0vendor,other\0"
        ));
        assert!(compatible_has_virtual_platform(
            b"apple,virtualization-generic-platform\0"
        ));
        assert!(compatible_has_virtual_platform(
            b"apple,arm-platform\0apple,virtualization-generic-platform\0"
        ));
    }

    #[test]
    fn compatible_requires_exact_entries() {
        assert!(!compatible_has_virtual_platform(b""));
        assert!(!compatible_has_virtual_platform(b"\0\0"));
        assert!(!compatible_has_virtual_platform(b"vendor,board"));
        assert!(!compatible_has_virtual_platform(b"vendor,virt-board\0"));
        assert!(!compatible_has_virtual_platform(
            b"linux,dummy-virt-extra\0"
        ));
        assert!(!compatible_has_virtual_platform(b"xlinux,dummy-virt\0"));
        assert!(!compatible_has_virtual_platform(
            b"linux,dummy-virt-extra\0x,linux,dummy-virt\0"
        ));
        assert!(!compatible_has_virtual_platform(
            b"vendor,board\0apple,virtualization-generic\0"
        ));
    }

    #[test]
    fn compatible_entries_detect_usable_content() {
        assert!(compatible_has_entries(b"vendor,board\0"));
        assert!(compatible_has_entries(b"vendor,board"));
        assert!(!compatible_has_entries(b""));
        assert!(!compatible_has_entries(b"\0\0"));
        assert!(!compatible_has_entries(b" \t\r\n\0"));
    }

    #[test]
    fn probe_returns_verifiable_token() {
        if let Some(token) = arm64_dt_hypervisor() {
            assert!(verify(token).is_ok());
        }
    }
}
