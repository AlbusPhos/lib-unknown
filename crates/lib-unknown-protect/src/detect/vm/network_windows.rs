// SPDX-License-Identifier: MPL-2.0

//! Windows 网络适配器 MAC OUI 辅助探针。
//!
//! 仅通过 `iphlpapi!GetAdaptersAddresses(AF_UNSPEC, flags=0)` 读取当前活动
//! 适配器并检查 Ethernet MAC 是否命中 VirtualBox 默认 OUI `08:00:27`。不读取
//! 注册表、不启用 `GAA_FLAG_INCLUDE_ALL_INTERFACES`（避免 ghost/伪接口），
//! 也不匹配 NAT 网段、驱动描述等弱信号。

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem;
use core::ptr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

use crate::detect::winapi;

/// `GetAdaptersAddresses` 的函数指针类型。
type GetAdaptersAddressesFn =
    unsafe extern "system" fn(u32, u32, *mut c_void, *mut u8, *mut u32) -> u32;

/// `AF_UNSPEC`。
const AF_UNSPEC: u32 = 0;
/// `ERROR_SUCCESS`。
const ERROR_SUCCESS: u32 = 0;
/// `ERROR_BUFFER_OVERFLOW`。
const ERROR_BUFFER_OVERFLOW: u32 = 111;
/// `ERROR_NO_DATA`。
const ERROR_NO_DATA: u32 = 232;
/// 适配器信息缓冲区保守上限（1 MiB）。
const MAX_ADAPTERS_BUFFER_BYTES: usize = 1024 * 1024;
/// 单次枚举允许的最大适配器节点数。
const MAX_ADAPTERS: usize = 256;

/// `IP_ADAPTER_ADDRESSES_LH` 所需前缀布局（到 `PhysicalAddressLength`）。
#[allow(dead_code)]
#[repr(C)]
struct IpAdapterAddressesPrefix {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddressesPrefix,
    adapter_name: *const u8,
    first_unicast_address: *const c_void,
    first_anycast_address: *const c_void,
    first_multicast_address: *const c_void,
    first_dns_server_address: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
}

#[cfg(target_pointer_width = "32")]
const _: () = assert!(mem::size_of::<IpAdapterAddressesPrefix>() == 56);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(mem::size_of::<IpAdapterAddressesPrefix>() == 96);

/// 判断 MAC 是否为 VirtualBox 默认 OUI `08:00:27`。
///
/// 仅接受长度恰好为 6 的 Ethernet MAC；其它长度或 OUI 返回 `false`。
#[poly]
fn mac_oui_is_virtualbox(mac: &[u8]) -> bool {
    if mac.len() != 6 {
        return false;
    }
    let oui = hide_bytes!(b"\x08\x00\x27");
    mac[0] == oui[0] && mac[1] == oui[1] && mac[2] == oui[2]
}

/// 解析适配器地址链表，判断是否存在活动 Ethernet 的 VirtualBox MAC。
///
/// 要求每个节点指针位于缓冲区内、对齐、`Length` 不小于前缀大小且不越界；
/// 指针越界、环/节点数超限、`PhysicalAddressLength > 8` 或链表畸形返回 `None`。
#[poly]
fn evaluate_adapter_buffer(buffer: &[u8]) -> Option<bool> {
    let base = buffer.as_ptr() as usize;
    let end = base.checked_add(buffer.len())?;
    let mut ptr = base as *const IpAdapterAddressesPrefix;
    let mut count = 0usize;
    let mut hit = false;
    while !ptr.is_null() {
        let addr = ptr as usize;
        let node_end = addr.checked_add(mem::size_of::<IpAdapterAddressesPrefix>())?;
        if addr < base || node_end > end || addr % mem::align_of::<IpAdapterAddressesPrefix>() != 0
        {
            return None;
        }
        // SAFETY: 已校验节点指针对齐且节点前缀完整落在缓冲区内；缓冲区由
        // `GetAdaptersAddresses` 写入或测试中构造为相同布局。
        let node = unsafe { &*ptr };
        let length = usize::try_from(node.length).ok()?;
        if length < mem::size_of::<IpAdapterAddressesPrefix>() || length > buffer.len() {
            return None;
        }
        let mac_len = usize::try_from(node.physical_address_length).ok()?;
        if mac_len > node.physical_address.len() {
            return None;
        }
        if mac_oui_is_virtualbox(&node.physical_address[..mac_len]) {
            hit = true;
        }
        ptr = node.next;
        count += 1;
        if count > MAX_ADAPTERS {
            return None;
        }
    }
    Some(hit)
}

/// 通过 `GetAdaptersAddresses` 检查活动适配器 MAC 是否使用 VBox OUI。
///
/// 成功枚举并解析完整链表时返回 `Some(token)`：令牌校验为 `true` 表示未发现
/// `08:00:27` OUI，`false` 表示命中。API 缺失、返回错误、缓冲区超限、分配失败
/// 或链表畸形返回 `None`；`ERROR_NO_DATA`（无活动适配器）返回通过令牌。
#[poly]
pub(super) fn mac_oui_virtualbox() -> Option<u64> {
    // SAFETY: iphlpapi!GetAdaptersAddresses 签名与本地函数指针类型一致；缺失时
    // 按需从系统目录加载 iphlpapi.dll。
    let get_adapters: GetAdaptersAddressesFn = unsafe {
        winapi::resolve_system_dll(
            &hide_bytes!(b"iphlpapi.dll\0"),
            &hide_bytes!(b"GetAdaptersAddresses\0"),
        )
    }?;

    let mut size: u32 = 0;
    // SAFETY: 空缓冲区/大小 0 为 API 文档允许的容量查询用法。
    let mut status =
        unsafe { get_adapters(AF_UNSPEC, 0, ptr::null_mut(), ptr::null_mut(), &mut size) };
    if status == ERROR_NO_DATA {
        return Some(crate::step_token(
            true,
            crate::scores::VM_WINDOWS_MAC_OUI_VIRTUALBOX,
        ));
    }
    let mut attempt = 0usize;
    while attempt < 2 {
        if status != ERROR_BUFFER_OVERFLOW && status != ERROR_SUCCESS {
            return None;
        }
        let size_usize = usize::try_from(size).ok()?;
        if size_usize == 0 || size_usize > MAX_ADAPTERS_BUFFER_BYTES {
            return None;
        }
        let words = size_usize.checked_add(7)? / 8;
        let mut storage: Vec<u64> = Vec::new();
        storage.try_reserve_exact(words).ok()?;
        storage.resize(words, 0);
        let capacity_bytes = words.checked_mul(8)?;
        let mut written_size = size;
        // SAFETY: `storage` 为 8 字节对齐可写缓冲且容量 >= `size` 字节；
        // 传入容量值不超过实际分配字节数。
        status = unsafe {
            get_adapters(
                AF_UNSPEC,
                0,
                ptr::null_mut(),
                storage.as_mut_ptr().cast::<u8>(),
                &mut written_size,
            )
        };
        if status == ERROR_SUCCESS {
            let written = usize::try_from(written_size).ok()?;
            if written == 0 || written > capacity_bytes {
                return None;
            }
            // SAFETY: `storage` 保持存活；`written <= capacity_bytes`，按字节
            // 视图访问已写入的适配器链表。
            let bytes =
                unsafe { core::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), written) };
            let hit = evaluate_adapter_buffer(bytes)?;
            return Some(crate::step_token(
                !hit,
                crate::scores::VM_WINDOWS_MAC_OUI_VIRTUALBOX,
            ));
        }
        if status == ERROR_NO_DATA {
            return Some(crate::step_token(
                true,
                crate::scores::VM_WINDOWS_MAC_OUI_VIRTUALBOX,
            ));
        }
        if status == ERROR_BUFFER_OVERFLOW && attempt == 0 {
            size = written_size;
            attempt += 1;
            continue;
        }
        return None;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    /// OUI 判断要求长度恰好 6 且前三字节为 08:00:27。
    #[test]
    fn mac_oui_cases() {
        assert!(mac_oui_is_virtualbox(&[0x08, 0x00, 0x27, 0x15, 0x51, 0x39]));
        assert!(mac_oui_is_virtualbox(&[0x08, 0x00, 0x27, 0x00, 0x00, 0x00]));
        assert!(!mac_oui_is_virtualbox(&[
            0x08, 0x00, 0x26, 0x15, 0x51, 0x39
        ]));
        assert!(!mac_oui_is_virtualbox(&[
            0x00, 0x50, 0x56, 0x11, 0x22, 0x33
        ]));
        assert!(!mac_oui_is_virtualbox(&[0x08, 0x00, 0x27]));
        assert!(!mac_oui_is_virtualbox(&[0x08, 0x00, 0x27, 1, 2, 3, 4]));
        assert!(!mac_oui_is_virtualbox(&[]));
    }

    #[test]
    fn adapter_prefix_layout_matches_abi() {
        assert_eq!(mem::offset_of!(IpAdapterAddressesPrefix, length), 0);
        assert_eq!(mem::offset_of!(IpAdapterAddressesPrefix, if_index), 4);
        assert_eq!(mem::offset_of!(IpAdapterAddressesPrefix, next), 8);
        assert_eq!(
            mem::offset_of!(IpAdapterAddressesPrefix, physical_address_length),
            if cfg!(target_pointer_width = "64") {
                88
            } else {
                52
            }
        );
        assert_eq!(
            mem::offset_of!(IpAdapterAddressesPrefix, physical_address),
            if cfg!(target_pointer_width = "64") {
                80
            } else {
                44
            }
        );
    }

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_probe_returns_verifiable_token() {
        if let Some(token) = mac_oui_virtualbox() {
            assert!(verify(token).is_ok());
        }
    }
}
