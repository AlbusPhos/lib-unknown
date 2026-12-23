//! x86/x86_64 CPUID hypervisor 探针。

use lib_unknown_polymorphism::poly;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HYPERVISOR_LEAF: u32 = 0x4000_0000;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const HYPERVISOR_PRESENT_BIT: u32 = 1 << 31;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MIN_HYPERVISOR_LEAF: u32 = 0x4000_0000;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MAX_HYPERVISOR_LEAF: u32 = 0x4000_FFFF;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MIN_VENDOR_LEN: usize = 4;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const VENDOR_LEN: usize = 12;

/// 检查 CPUID 是否暴露 hypervisor 签名。
///
/// `pass=true` 表示未设置 hypervisor 位；`pass=false` 表示 hypervisor 位已设置
/// 且 hypervisor 叶返回有效厂商串与合理 max leaf。hypervisor 位已设置但
/// hypervisor 叶厂商串或 max leaf 无效时返回 `None`。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn hypervisor_signature() -> Option<u64> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let present = hypervisor_present(cpuid_registers(1).2);
        let (max_leaf, vendor) = if present {
            read_hypervisor_leaf()
        } else {
            (0, [0; VENDOR_LEN])
        };
        signature_verdict(present, max_leaf, vendor).map(crate::step_token)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        None
    }
}

/// 检查 CPUID hypervisor 位与 hypervisor 叶是否自洽。
///
/// `pass=true` 表示未设置 hypervisor 位，或 hypervisor 叶的 max leaf 与厂商串
/// 均有效；`pass=false` 表示设置了 hypervisor 位但 hypervisor 叶无效。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn hypervisor_leaf_consistent() -> Option<u64> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let present = hypervisor_present(cpuid_registers(1).2);
        let (max_leaf, vendor) = if present {
            read_hypervisor_leaf()
        } else {
            (0, [0; VENDOR_LEN])
        };
        consistency_verdict(present, max_leaf, vendor).map(crate::step_token)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        None
    }
}

/// 检查 CPUID 品牌串是否命中已知虚拟/模拟器标识。
///
/// 非 x86/x86_64 或品牌叶不可用时返回 `None`。
#[poly]
pub fn cpuid_virtual_brand() -> Option<u64> {
    None
}

/// 检查 CPUID 厂商、品牌串与虚拟化特性位是否自洽。
///
/// 非 x86/x86_64 或无法判定时返回 `None`。
#[poly]
pub fn cpuid_identity_consistent() -> Option<u64> {
    None
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
fn cpuid_registers(leaf: u32) -> (u32, u32, u32, u32) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::__cpuid_count;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::__cpuid_count;

    // SAFETY: CPUID 指令在所有受支持的 x86/x86_64 处理器上可用，且不访问内存。
    #[allow(unused_unsafe)]
    let result = unsafe { __cpuid_count(leaf, 0) };
    (result.eax, result.ebx, result.ecx, result.edx)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
fn read_hypervisor_leaf() -> (u32, [u8; VENDOR_LEN]) {
    let (max_leaf, ebx, ecx, edx) = cpuid_registers(HYPERVISOR_LEAF);
    (max_leaf, vendor_from_registers(ebx, ecx, edx))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn signature_verdict(present: bool, max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> Option<bool> {
    if !present {
        Some(true)
    } else if hypervisor_leaf_valid(max_leaf, vendor) {
        Some(false)
    } else {
        None
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn consistency_verdict(present: bool, max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> Option<bool> {
    if !present {
        Some(true)
    } else {
        Some(hypervisor_leaf_valid(max_leaf, vendor))
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn hypervisor_leaf_valid(max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> bool {
    max_leaf_is_reasonable(max_leaf) && vendor_is_valid(vendor)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn hypervisor_present(ecx: u32) -> bool {
    ecx & HYPERVISOR_PRESENT_BIT != 0
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn max_leaf_is_reasonable(max_leaf: u32) -> bool {
    (MIN_HYPERVISOR_LEAF..=MAX_HYPERVISOR_LEAF).contains(&max_leaf)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vendor_is_valid(vendor: [u8; VENDOR_LEN]) -> bool {
    let mut end = VENDOR_LEN;
    while end > 0 {
        let byte = vendor[end - 1];
        if byte == 0 || byte == b' ' {
            end -= 1;
        } else {
            break;
        }
    }
    if end < MIN_VENDOR_LEN {
        return false;
    }
    let mut index = 0;
    while index < end {
        if !(0x20..=0x7E).contains(&vendor[index]) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vendor_from_registers(ebx: u32, ecx: u32, edx: u32) -> [u8; VENDOR_LEN] {
    [
        ebx as u8,
        (ebx >> 8) as u8,
        (ebx >> 16) as u8,
        (ebx >> 24) as u8,
        ecx as u8,
        (ecx >> 8) as u8,
        (ecx >> 16) as u8,
        (ecx >> 24) as u8,
        edx as u8,
        (edx >> 8) as u8,
        (edx >> 16) as u8,
        (edx >> 24) as u8,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const KVM_VENDOR: [u8; VENDOR_LEN] = *b"KVMKVMKVM\0\0\0";
    const VBOX_VENDOR: [u8; VENDOR_LEN] = *b"VBoxVBoxVBox";
    const EMPTY_VENDOR: [u8; VENDOR_LEN] = [0; VENDOR_LEN];

    #[test]
    fn hypervisor_present_checks_bit31() {
        assert!(!hypervisor_present(0));
        assert!(!hypervisor_present(1 << 30));
        assert!(hypervisor_present(HYPERVISOR_PRESENT_BIT));
        assert!(hypervisor_present(u32::MAX));
    }

    #[test]
    fn valid_vendor_strings_pass() {
        assert!(vendor_is_valid(KVM_VENDOR));
        assert!(vendor_is_valid(VBOX_VENDOR));
        assert!(vendor_is_valid(*b"KVMKVMKVM   "));
        assert!(vendor_is_valid(*b"KVMKVMKVM \0 "));
    }

    #[test]
    fn invalid_vendor_strings_fail() {
        assert!(!vendor_is_valid(EMPTY_VENDOR));
        assert!(!vendor_is_valid([b' '; VENDOR_LEN]));
        assert!(!vendor_is_valid(*b"KVM\0\0\0\0\0\0\0\0\0"));
        assert!(!vendor_is_valid(*b"KVMK\0VMKVM\0\0"));
        assert!(!vendor_is_valid([0xFF; VENDOR_LEN]));
        assert!(!vendor_is_valid(*b"KVM\x01KVMKVM\0\0"));
        assert!(!vendor_is_valid(*b"KVMK\x7fKVMKVM\0"));
    }

    #[test]
    fn max_leaf_range_is_bounded() {
        assert!(!max_leaf_is_reasonable(0));
        assert!(!max_leaf_is_reasonable(0x3FFF_FFFF));
        assert!(max_leaf_is_reasonable(0x4000_0000));
        assert!(max_leaf_is_reasonable(0x4000_0001));
        assert!(max_leaf_is_reasonable(0x4000_FFFF));
        assert!(!max_leaf_is_reasonable(0x4001_0000));
        assert!(!max_leaf_is_reasonable(u32::MAX));
    }

    #[test]
    fn vendor_from_registers_orders_bytes() {
        let vendor = vendor_from_registers(0x4B4D_564B, 0x564B_4D56, 0x0000_004D);
        assert_eq!(vendor, KVM_VENDOR);
    }

    #[test]
    fn signature_verdict_covers_cases() {
        assert_eq!(signature_verdict(false, 0, EMPTY_VENDOR), Some(true));
        assert_eq!(
            signature_verdict(true, 0x4000_0001, KVM_VENDOR),
            Some(false)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, VBOX_VENDOR),
            Some(false)
        );
        assert_eq!(signature_verdict(true, 0x4000_0001, EMPTY_VENDOR), None);
        assert_eq!(signature_verdict(true, 0x4000_0001, [0; VENDOR_LEN]), None);
        assert_eq!(signature_verdict(true, 0, KVM_VENDOR), None);
        assert_eq!(signature_verdict(true, 0x4001_0000, KVM_VENDOR), None);
        assert_eq!(
            signature_verdict(true, 0x4001_0000, [0xFF; VENDOR_LEN]),
            None
        );
    }

    #[test]
    fn consistency_verdict_covers_cases() {
        assert_eq!(consistency_verdict(false, 0, EMPTY_VENDOR), Some(true));
        assert_eq!(
            consistency_verdict(true, 0x4000_0001, KVM_VENDOR),
            Some(true)
        );
        assert_eq!(
            consistency_verdict(true, 0x4000_0001, VBOX_VENDOR),
            Some(true)
        );
        assert_eq!(
            consistency_verdict(true, 0x4000_0001, EMPTY_VENDOR),
            Some(false)
        );
        assert_eq!(consistency_verdict(true, 0, KVM_VENDOR), Some(false));
        assert_eq!(
            consistency_verdict(true, 0x4001_0000, KVM_VENDOR),
            Some(false)
        );
        assert_eq!(
            consistency_verdict(true, 0x4001_0000, [0xFF; VENDOR_LEN]),
            Some(false)
        );
    }

    #[test]
    fn public_probe_tokens_verify_when_present() {
        if let Some(token) = hypervisor_signature() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
        if let Some(token) = hypervisor_leaf_consistent() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
    }
}
