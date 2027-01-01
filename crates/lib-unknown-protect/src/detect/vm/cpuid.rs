// SPDX-License-Identifier: MPL-2.0

//! x86/x86_64 CPUID hypervisor 探针。

use lib_unknown_polymorphism::poly;

/// CPUID 基础特性叶（leaf 1）编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BASIC_FEATURE_LEAF: u32 = 1;
/// CPUID 扩展功能最大叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const EXTENDED_MAX_LEAF: u32 = 0x8000_0000;
/// CPUID 扩展特性叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const EXTENDED_FEATURE_LEAF: u32 = 0x8000_0001;
/// CPUID 品牌串首叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BRAND_STRING_START_LEAF: u32 = 0x8000_0002;
/// CPUID 品牌串中段叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BRAND_STRING_MIDDLE_LEAF: u32 = 0x8000_0003;
/// CPUID 品牌串末叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const BRAND_STRING_END_LEAF: u32 = 0x8000_0004;
/// leaf 1 ECX 中的 VMX 特性位。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const VMX_BIT: u32 = 1 << 5;
/// 扩展特性叶 ECX 中的 SVM 特性位。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const SVM_BIT: u32 = 1 << 2;
/// CPUID 品牌串固定长度（字节）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const BRAND_STRING_LEN: usize = 48;
/// hypervisor 厂商叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HYPERVISOR_LEAF: u32 = 0x4000_0000;
/// hypervisor 接口签名叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const HYPERVISOR_INTERFACE_LEAF: u32 = 0x4000_0001;
/// VirtualBox Hyper-V paravirt 接口签名 `Hv#1`（EAX 小端数值）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const HYPERVISOR_INTERFACE_HV1: u32 = 0x3123_7648;
/// VirtualBox CPUID hypervisor 厂商串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const VBOX_HYPERVISOR_VENDOR: &[u8] = b"VBoxVBoxVBox";
/// Microsoft Hyper-V / VBS 根分区暴露的 CPUID hypervisor 厂商串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MICROSOFT_HV_VENDOR: &[u8] = b"Microsoft Hv";
/// leaf 1 ECX 中的 hypervisor present 位。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const HYPERVISOR_PRESENT_BIT: u32 = 1 << 31;
/// hypervisor 叶允许的最小 max leaf。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MIN_HYPERVISOR_LEAF: u32 = 0x4000_0000;
/// hypervisor 叶允许的最大 max leaf。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MAX_HYPERVISOR_LEAF: u32 = 0x4000_FFFF;
/// 有效 hypervisor 厂商串的最小长度。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const MIN_VENDOR_LEN: usize = 4;
/// CPUID 厂商串固定长度（字节）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const VENDOR_LEN: usize = 12;

/// 已知虚拟化/模拟器的保守 CPUID 品牌前缀。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const VIRTUAL_BRAND_PREFIXES: [&[u8]; 10] = [
    b"QEMU",
    b"KVM",
    b"XEN",
    b"BOCHS",
    b"VIRTUALBOX",
    b"VMWARE",
    b"TCG",
    b"BHYVE",
    b"ACRN",
    b"MICROSOFT HV",
];

/// 已知 hypervisor 厂商签名（去除尾部 NUL/空格后的规范形式）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const KNOWN_HYPERVISOR_VENDORS: [&[u8]; 13] = [
    b"VMwareVMware",
    b"KVMKVMKVM",
    b"Microsoft Hv",
    b"VBoxVBoxVBox",
    b"XenVMMXenVMM",
    b"TCGTCGTCGTCG",
    b"bhyve bhyve",
    b"prl hyperv",
    b"ACRNACRNACRN",
    b"Apple VZ",
    b"QNXQVMBSQG",
    b"Linux KVM Hv",
    b"lrpepyh vr",
];

/// GenuineIntel 厂商串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const INTEL_VENDOR: [u8; VENDOR_LEN] = *b"GenuineIntel";
/// AuthenticAMD 厂商串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const AMD_VENDOR: [u8; VENDOR_LEN] = *b"AuthenticAMD";
/// GenuineIntel 品牌串中不应出现的 AMD 标记。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const AMD_BRAND_MARKER: &[u8] = b"AMD";
/// AuthenticAMD 品牌串中不应出现的 Intel 标记。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
const INTEL_BRAND_MARKER: &[u8] = b"Intel";

/// 检查 CPUID 是否暴露非 Microsoft hypervisor 签名。
///
/// 读取 CPUID leaf 1 ECX bit31 判断是否声明存在 hypervisor：
/// - bit31 未设置：`pass=true`，本探针不检查 bit31 清零时的隐藏叶，隐藏叶
///   自洽性由 `hypervisor_leaf_consistent` 负责；
/// - bit31 已设置且 leaf `0x4000_0000` 的厂商串去除尾部填充后精确等于
///   `Microsoft Hv`：`pass=true`。Windows 真机开启 VBS/HVCI 时同样暴露
///   Hyper-V 根分区签名；本探针按决策对 `Microsoft Hv` 直接放行（Hyper-V
///   guest 由其它平台/固件探针区分）；
/// - bit31 已设置且为其它/无效/空 hypervisor 厂商串：无论 max leaf 是否有效，
///   均返回 `pass=false`（命中/按风险编码）；无效或空 hypervisor 叶不会返回
///   `None` 或通过。
///
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
pub fn hypervisor_signature() -> Option<u64> {
    let basic_max = cpuid_registers(0).0;
    let present = basic_max >= BASIC_FEATURE_LEAF && hypervisor_present(cpuid_registers(1).2);
    let (max_leaf, vendor) = if present {
        read_hypervisor_leaf()
    } else {
        (0, [0; VENDOR_LEN])
    };
    signature_verdict(present, max_leaf, vendor)
        .map(|pass| crate::step_token(pass, crate::scores::VM_CPUID_HYPERVISOR_SIGNATURE))
}

/// 检查 CPUID hypervisor 位与 hypervisor 叶是否自洽。
///
/// 读取 CPUID leaf 1 ECX bit31 与 leaf `0x4000_0000`（EAX max leaf、
/// EBX/ECX/EDX 厂商串）：
/// - bit31 已设置：max leaf 位于 `0x4000_0000..=0x4000_FFFF` 且厂商串有效时
///   `pass=true`，否则 `pass=false`；
/// - bit31 未设置：仍查询 leaf `0x4000_0000`，若返回已知 hypervisor 厂商串且
///   max leaf 合理，说明存在隐藏签名，判定 `pass=false`；返回全零、空串、
///   未知或无效串时 `pass=true`。
///
/// 返回 `Some(token)` 时，令牌校验为 `true` 表示自洽（未发现风险），`false`
/// 表示命中不一致。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
pub fn hypervisor_leaf_consistent() -> Option<u64> {
    let basic_max = cpuid_registers(0).0;
    let present = basic_max >= BASIC_FEATURE_LEAF && hypervisor_present(cpuid_registers(1).2);
    let (max_leaf, vendor) = read_hypervisor_leaf();
    consistency_verdict(present, max_leaf, vendor)
        .map(|pass| crate::step_token(pass, crate::scores::VM_CPUID_HYPERVISOR_LEAF_CONSISTENT))
}

/// 判定 CPUID hypervisor 厂商串与接口签名是否匹配 VirtualBox 组合。
///
/// 要求去除尾部 NUL/空白后的厂商串精确等于 `VBoxVBoxVBox`，且 leaf
/// `0x4000_0001` 的 EAX 精确等于 `Hv#1`（小端数值 `0x3123_7648`）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vbox_hypervisor_identity_verdict(vendor: [u8; VENDOR_LEN], interface_eax: u32) -> bool {
    trim_brand(&vendor) == VBOX_HYPERVISOR_VENDOR && interface_eax == HYPERVISOR_INTERFACE_HV1
}

/// 检查 CPUID 是否同时暴露 VirtualBox hypervisor 厂商串与 `Hv#1` 接口签名。
///
/// 读取 leaf `0x4000_0000` 的 12 字节厂商串与 leaf `0x4000_0001` 的 EAX：
/// 厂商串去除尾部 NUL/空白后精确等于 `VBoxVBoxVBox` 且接口 EAX 为 `Hv#1`
/// 时令牌校验为 `false`（命中风险）；其它情况返回可校验的通过令牌
/// （`true`）。基础最大叶小于 1 时返回 `None`。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
pub fn cpuid_vbox_hypervisor() -> Option<u64> {
    if cpuid_registers(0).0 < BASIC_FEATURE_LEAF {
        return None;
    }
    let (_, vendor) = read_hypervisor_leaf();
    let (interface_eax, _, _, _) = cpuid_registers(HYPERVISOR_INTERFACE_LEAF);
    Some(crate::step_token(
        !vbox_hypervisor_identity_verdict(vendor, interface_eax),
        crate::scores::VM_CPUID_VBOX_HYPERVISOR,
    ))
}

/// 检查 CPUID 品牌串是否命中已知虚拟/模拟器标识。
///
/// 读取 CPUID 扩展功能最大叶 `0x8000_0000`，小于 `0x8000_0004` 时返回
/// `None`；否则读取 `0x8000_0002..=0x8000_0004` 拼出 48 字节品牌串，去除
/// 首尾 ASCII 空白与 NUL。去除后为空时返回 `None`；命中保守的已知虚拟/
/// 模拟器品牌前缀（ASCII 大小写不敏感：`QEMU`、`KVM`、`XEN`、`BOCHS`、
/// `VIRTUALBOX`、`VMWARE`、`TCG`、`BHYVE`、`ACRN`、`MICROSOFT HV`）时令牌
/// 校验为 `false`（命中风险），其他非空品牌串令牌校验为 `true`（未发现风险）。
///
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
pub fn cpuid_virtual_brand() -> Option<u64> {
    let max_leaf = extended_max_leaf();
    if max_leaf < BRAND_STRING_END_LEAF {
        return None;
    }
    let brand = read_brand_string();
    brand_verdict(&brand).map(|pass| crate::step_token(pass, crate::scores::VM_CPUID_VIRTUAL_BRAND))
}

/// 检查 CPUID 厂商、品牌串与虚拟化特性位是否自洽。
///
/// 读取 CPUID leaf 0 厂商串，仅处理 `GenuineIntel` 与 `AuthenticAMD`，
/// 其他厂商返回 `None`。可执行检查包括：
/// - 扩展最大叶至少为 `0x8000_0004` 且品牌串非空时：GenuineIntel 品牌串
///   出现按 ASCII 字母数字边界识别的 `AMD` token，或 AuthenticAMD 品牌串
///   出现独立 `Intel` token（均大小写不敏感），判定不一致；
/// - leaf 1 可用时：AuthenticAMD 厂商出现 ECX bit5（VMX）=1 判定不一致；
/// - 扩展最大叶至少为 `0x8000_0001` 时读取 leaf `0x8000_0001` ECX bit2
///   （SVM）：GenuineIntel 厂商出现 SVM=1 判定不一致。
///
/// 针对当前厂商没有任何可执行检查（例如 GenuineIntel 且扩展叶与品牌串均
/// 不可用）时返回 `None`；存在矛盾时令牌校验为 `false`（命中风险），未发现
/// 矛盾时令牌校验为 `true`（未发现风险）。
///
/// 本探针只检查 CPUID 身份自洽性，命中率不等于通用 VM 检测率。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
pub fn cpuid_identity_consistent() -> Option<u64> {
    let (max_basic_leaf, ebx, ecx, edx) = cpuid_registers(0);
    let vendor = vendor_from_basic_registers(ebx, edx, ecx);
    if vendor != INTEL_VENDOR && vendor != AMD_VENDOR {
        return None;
    }
    let vmx = if max_basic_leaf >= BASIC_FEATURE_LEAF {
        let feature_ecx = cpuid_registers(BASIC_FEATURE_LEAF).2;
        Some(feature_ecx & VMX_BIT != 0)
    } else {
        None
    };
    let max_extended_leaf = extended_max_leaf();
    let svm = if max_extended_leaf >= EXTENDED_FEATURE_LEAF {
        let feature_ecx = cpuid_registers(EXTENDED_FEATURE_LEAF).2;
        Some(feature_ecx & SVM_BIT != 0)
    } else {
        None
    };
    let verdict = if max_extended_leaf >= BRAND_STRING_END_LEAF {
        let brand = read_brand_string();
        identity_consistency_verdict(vendor, Some(&brand[..]), vmx, svm)
    } else {
        identity_consistency_verdict(vendor, None, vmx, svm)
    };
    verdict.map(|pass| crate::step_token(pass, crate::scores::VM_CPUID_IDENTITY_CONSISTENT))
}

/// 读取指定 CPUID 叶（子叶 0）的四个寄存器，返回 `(EAX, EBX, ECX, EDX)`。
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

/// 读取 CPUID 扩展功能最大叶编号。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
fn extended_max_leaf() -> u32 {
    cpuid_registers(EXTENDED_MAX_LEAF).0
}

/// 读取 CPUID hypervisor 叶 `0x4000_0000`，返回 `(EAX max leaf, 厂商串)`。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
fn read_hypervisor_leaf() -> (u32, [u8; VENDOR_LEN]) {
    let (max_leaf, ebx, ecx, edx) = cpuid_registers(HYPERVISOR_LEAF);
    (max_leaf, vendor_from_registers(ebx, ecx, edx))
}

/// 读取扩展品牌叶 `0x8000_0002..=0x8000_0004` 并拼成 48 字节品牌串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[poly]
fn read_brand_string() -> [u8; BRAND_STRING_LEN] {
    let leaves = [
        cpuid_registers(BRAND_STRING_START_LEAF),
        cpuid_registers(BRAND_STRING_MIDDLE_LEAF),
        cpuid_registers(BRAND_STRING_END_LEAF),
    ];
    brand_from_registers(leaves)
}

/// 将三个品牌叶的寄存器值按 little-endian 顺序拼成 48 字节品牌串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn brand_from_registers(leaves: [(u32, u32, u32, u32); 3]) -> [u8; BRAND_STRING_LEN] {
    let mut brand = [0u8; BRAND_STRING_LEN];
    let mut leaf_index = 0;
    while leaf_index < leaves.len() {
        let (eax, ebx, ecx, edx) = leaves[leaf_index];
        let registers = [eax, ebx, ecx, edx];
        let mut register_index = 0;
        while register_index < 4 {
            let value = registers[register_index];
            let offset = leaf_index * 16 + register_index * 4;
            brand[offset] = value as u8;
            brand[offset + 1] = (value >> 8) as u8;
            brand[offset + 2] = (value >> 16) as u8;
            brand[offset + 3] = (value >> 24) as u8;
            register_index += 1;
        }
        leaf_index += 1;
    }
    brand
}

/// 去除品牌字节串首尾的 NUL 与 ASCII 空白，返回裁剪后的切片。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn trim_brand(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && (bytes[start] == 0 || bytes[start].is_ascii_whitespace()) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start {
        let last = bytes[end - 1];
        if last == 0 || last.is_ascii_whitespace() {
            end -= 1;
        } else {
            break;
        }
    }
    &bytes[start..end]
}

/// 判断已裁剪品牌串是否以已知虚拟/模拟器品牌前缀开头。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn is_known_virtual_brand(brand: &[u8]) -> bool {
    VIRTUAL_BRAND_PREFIXES.iter().any(|prefix| {
        brand.len() >= prefix.len() && brand[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

/// 根据原始品牌字节串判定风险：为空返回 `None`，命中已知虚拟/模拟器品牌
/// 返回 `Some(false)`，其他非空品牌返回 `Some(true)`。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn brand_verdict(brand: &[u8]) -> Option<bool> {
    let trimmed = trim_brand(brand);
    if trimmed.is_empty() {
        None
    } else {
        Some(!is_known_virtual_brand(trimmed))
    }
}

/// 按 ASCII 字母数字词边界做大小写不敏感 token 搜索。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn contains_ascii_token(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let last_start = haystack.len() - needle.len();
    let mut start = 0;
    while start <= last_start {
        let end = start + needle.len();
        let left_boundary = start == 0 || !haystack[start - 1].is_ascii_alphanumeric();
        let right_boundary = end == haystack.len() || !haystack[end].is_ascii_alphanumeric();
        if left_boundary && right_boundary {
            let mut index = 0;
            let mut matched = true;
            while index < needle.len() {
                if !haystack[start + index].eq_ignore_ascii_case(&needle[index]) {
                    matched = false;
                    break;
                }
                index += 1;
            }
            if matched {
                return true;
            }
        }
        start += 1;
    }
    false
}

/// 根据厂商串、可选品牌串、VMX 与 SVM 特征位判定 CPUID 身份自洽性。
///
/// 仅 `GenuineIntel` 与 `AuthenticAMD` 有判定；其他厂商或当前厂商没有任何
/// 可执行检查时返回 `None`，存在矛盾返回 `Some(false)`，否则返回 `Some(true)`。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn identity_consistency_verdict(
    vendor: [u8; VENDOR_LEN],
    brand: Option<&[u8]>,
    vmx: Option<bool>,
    svm: Option<bool>,
) -> Option<bool> {
    let is_intel = vendor == INTEL_VENDOR;
    let is_amd = vendor == AMD_VENDOR;
    if !is_intel && !is_amd {
        return None;
    }
    let mut checked = false;
    let mut contradictory = false;
    if let Some(raw_brand) = brand {
        let trimmed = trim_brand(raw_brand);
        if !trimmed.is_empty() {
            checked = true;
            let marker = if is_intel {
                AMD_BRAND_MARKER
            } else {
                INTEL_BRAND_MARKER
            };
            if contains_ascii_token(trimmed, marker) {
                contradictory = true;
            }
        }
    }
    let feature = if is_intel { svm } else { vmx };
    if let Some(feature_present) = feature {
        checked = true;
        if feature_present {
            contradictory = true;
        }
    }
    if checked { Some(!contradictory) } else { None }
}

/// 纯 helper：bit31 未设置返回 `Some(true)`；设置且厂商为 `Microsoft Hv` 时
/// 直接返回 `Some(true)`（VBS/HVCI 真机与 Hyper-V 共用该签名）；其它任何
/// 厂商串（包括无效/空 hypervisor 叶）均返回 `Some(false)`（风险编码）。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn signature_verdict(present: bool, _max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> Option<bool> {
    if !present || trim_brand(&vendor) == MICROSOFT_HV_VENDOR {
        Some(true)
    } else {
        // 非 Microsoft Hv：无论 hypervisor 叶是否有效都按风险编码。
        Some(false)
    }
}

/// 纯 helper：bit31 设置时校验 hypervisor 叶有效性；未设置时检查隐藏叶是否
/// 暴露已知 hypervisor 签名（要求 max leaf 合理且厂商串命中已知签名）。
/// 返回 `Some(true)` 表示自洽，`Some(false)` 表示命中不一致。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn consistency_verdict(present: bool, max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> Option<bool> {
    if present {
        Some(hypervisor_leaf_valid(max_leaf, vendor))
    } else {
        Some(!hidden_hypervisor_signature(max_leaf, vendor))
    }
}

/// 判断 hypervisor 叶 max leaf 合理且厂商串有效。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn hypervisor_leaf_valid(max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> bool {
    max_leaf_is_reasonable(max_leaf) && vendor_is_valid(vendor)
}

/// 判断 bit31 未设置的隐藏叶是否同时返回合理 max leaf 与已知 hypervisor 厂商串。
///
/// 仅当 `max_leaf` 位于 `0x4000_0000..=0x4000_FFFF` 且厂商串去除尾部填充后
/// 精确等于 `KNOWN_HYPERVISOR_VENDORS` 中的签名时返回 `true`；缺少任一条件
/// 均不判定为隐藏 hypervisor 签名。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn hidden_hypervisor_signature(max_leaf: u32, vendor: [u8; VENDOR_LEN]) -> bool {
    max_leaf_is_reasonable(max_leaf) && known_hypervisor_vendor(vendor)
}

/// 判断厂商串去除尾部 NUL/空格后是否精确等于已知 hypervisor 厂商签名。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn known_hypervisor_vendor(vendor: [u8; VENDOR_LEN]) -> bool {
    let mut start = 0usize;
    while start < vendor.len() && (vendor[start] == 0 || vendor[start] == b' ') {
        start += 1;
    }
    let end = vendor_trimmed_end(vendor);
    if start >= end {
        return false;
    }
    let trimmed = &vendor[start..end];
    KNOWN_HYPERVISOR_VENDORS.contains(&trimmed)
}

/// 判断 leaf 1 ECX 的 bit31 hypervisor present 位是否设置。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn hypervisor_present(ecx: u32) -> bool {
    ecx & HYPERVISOR_PRESENT_BIT != 0
}

/// 判断 hypervisor max leaf 是否位于 `0x4000_0000..=0x4000_FFFF`。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn max_leaf_is_reasonable(max_leaf: u32) -> bool {
    (MIN_HYPERVISOR_LEAF..=MAX_HYPERVISOR_LEAF).contains(&max_leaf)
}

/// 计算去除尾部 NUL 与空格后的厂商串长度。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vendor_trimmed_end(vendor: [u8; VENDOR_LEN]) -> usize {
    let mut end = VENDOR_LEN;
    while end > 0 {
        let byte = vendor[end - 1];
        if byte == 0 || byte == b' ' {
            end -= 1;
        } else {
            break;
        }
    }
    end
}

/// 判断厂商串去除尾部填充后是否至少 4 字节且全部为可打印 ASCII。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vendor_is_valid(vendor: [u8; VENDOR_LEN]) -> bool {
    let end = vendor_trimmed_end(vendor);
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

/// 按 EBX/ECX/EDX little-endian 顺序将寄存器值拼成 12 字节厂商串。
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

/// 按 CPUID leaf 0 的 EBX/EDX/ECX 顺序将寄存器值拼成 12 字节厂商串。
#[cfg(any(target_arch = "x86", target_arch = "x86_64", test))]
#[poly]
fn vendor_from_basic_registers(ebx: u32, edx: u32, ecx: u32) -> [u8; VENDOR_LEN] {
    vendor_from_registers(ebx, edx, ecx)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KVM_VENDOR: [u8; VENDOR_LEN] = *b"KVMKVMKVM\0\0\0";
    const VBOX_VENDOR: [u8; VENDOR_LEN] = *b"VBoxVBoxVBox";
    const MICROSOFT_HV: [u8; VENDOR_LEN] = *b"Microsoft Hv";
    const EMPTY_VENDOR: [u8; VENDOR_LEN] = [0; VENDOR_LEN];
    const UNKNOWN_VENDOR: [u8; VENDOR_LEN] = *b"UnknownHV\0\0\0";
    const EMPTY_BRAND: [u8; BRAND_STRING_LEN] = [0; BRAND_STRING_LEN];

    const INTEL_BRAND: &[u8] = b"Intel(R) Core(TM) i5-1135G7 CPU @ 2.40GHz";
    const INTEL_BRAND_AMD_MARKER: &[u8] = b"amd ryzen 7 5800X";
    const INTEL_BRAND_AMD64_COINCIDENCE: &[u8] = b"Intel(R) Core(TM) i5-1135G7 (AMD64)";
    const AMD_BRAND: &[u8] = b"AMD Ryzen 7 5800X 8-Core Processor";
    const AMD_BRAND_INTEL_MARKER: &[u8] = b"INTEL(R) XEON(R) CPU";
    const AMD_BRAND_INTEL_COINCIDENCE: &[u8] = b"AMD Ryzen 7 5800X Intelligent";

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
    fn vendor_from_basic_registers_matches_leaf0_order() {
        let intel = vendor_from_basic_registers(0x756E_6547, 0x4965_6E69, 0x6C65_746E);
        assert_eq!(intel, INTEL_VENDOR);
        let amd = vendor_from_basic_registers(0x6874_7541, 0x6974_6E65, 0x444D_4163);
        assert_eq!(amd, AMD_VENDOR);
    }

    #[test]
    fn known_hypervisor_vendors_are_recognized() {
        let known: [[u8; VENDOR_LEN]; 9] = [
            *b"VMwareVMware",
            *b"KVMKVMKVM\0\0\0",
            *b"Microsoft Hv",
            *b"VBoxVBoxVBox",
            *b"XenVMMXenVMM",
            *b"TCGTCGTCGTCG",
            *b"bhyve bhyve ",
            *b"prl hyperv  ",
            *b"ACRNACRNACRN",
        ];
        for vendor in known {
            assert!(known_hypervisor_vendor(vendor));
            assert!(hidden_hypervisor_signature(0x4000_0001, vendor));
        }
        assert!(known_hypervisor_vendor(*b"KVMKVMKVM   "));
        assert!(!known_hypervisor_vendor(EMPTY_VENDOR));
        assert!(!known_hypervisor_vendor([b' '; VENDOR_LEN]));
        assert!(!known_hypervisor_vendor([0xFF; VENDOR_LEN]));
        assert!(!known_hypervisor_vendor(UNKNOWN_VENDOR));
        assert!(!known_hypervisor_vendor(*b"KVMKVMKVMX\0\0"));
        assert!(!hidden_hypervisor_signature(0, KVM_VENDOR));
        assert!(!hidden_hypervisor_signature(0x3FFF_FFFF, KVM_VENDOR));
        assert!(!hidden_hypervisor_signature(0x4001_0000, KVM_VENDOR));
        assert!(!hidden_hypervisor_signature(u32::MAX, KVM_VENDOR));
        assert!(!hidden_hypervisor_signature(0x4000_0001, EMPTY_VENDOR));
        assert!(!hidden_hypervisor_signature(0x4000_0001, UNKNOWN_VENDOR));
    }

    #[test]
    fn brand_fixtures_cover_virtual_and_normal_cpus() {
        let virtual_brands: [&[u8]; 5] = [
            b"QEMU TCG CPU version 2.5+",
            b"QEMU Virtual CPU version 2.5+",
            b"Bochs",
            b"VirtualBox",
            b"VMware Virtual Platform",
        ];
        for brand in virtual_brands {
            assert_eq!(brand_verdict(brand), Some(false));
        }
        assert_eq!(
            brand_verdict(b" \tQEMU TCG CPU version 2.5+ \0\0"),
            Some(false)
        );
        assert_eq!(brand_verdict(b"\0QEMU TCG CPU version 2.5+"), Some(false));
        assert_eq!(
            brand_verdict(b"\0 \t\0QEMU Virtual CPU version 2.5+\0 \0"),
            Some(false)
        );

        let normal_brands: [&[u8]; 4] = [
            INTEL_BRAND,
            b"Intel Core Processor (Haswell)",
            AMD_BRAND,
            b"Virtually Normal QEMU CPU",
        ];
        for brand in normal_brands {
            assert_eq!(brand_verdict(brand), Some(true));
        }

        assert_eq!(brand_verdict(b""), None);
        assert_eq!(brand_verdict(&EMPTY_BRAND), None);
        assert_eq!(brand_verdict(b"   \t\r\n\0 \0"), None);
    }

    #[test]
    fn brand_from_registers_orders_leaves_and_bytes() {
        let leaves = [
            (0x4443_4241, 0x4847_4645, 0x4C4B_4A49, 0x504F_4E4D),
            (0x5453_5251, 0x5857_5655, 0x5C5B_5A59, 0x605F_5E5D),
            (0x6463_6261, 0x6867_6665, 0x6C6B_6A69, 0x706F_6E6D),
        ];
        let brand = brand_from_registers(leaves);
        assert_eq!(brand.len(), BRAND_STRING_LEN);
        assert_eq!(&brand[..16], b"ABCDEFGHIJKLMNOP");
        assert_eq!(&brand[16..32], b"QRSTUVWXYZ[\\]^_`");
        assert_eq!(&brand[32..], b"abcdefghijklmnop");
    }

    #[test]
    fn contains_ascii_token_checks_boundaries_case_insensitively() {
        assert!(contains_ascii_token(b"AMD Ryzen 7", b"AMD"));
        assert!(contains_ascii_token(b"amd ryzen 7", b"AMD"));
        assert!(contains_ascii_token(b"(AMD)", b"AMD"));
        assert!(contains_ascii_token(b"Genuine Intel CPU", b"Intel"));
        assert!(contains_ascii_token(b"INTEL(R) XEON", b"Intel"));
        assert!(!contains_ascii_token(b"AMD64 processor", b"AMD"));
        assert!(!contains_ascii_token(b"Intelligent CPU", b"Intel"));
        assert!(!contains_ascii_token(b"XIntel", b"Intel"));
        assert!(!contains_ascii_token(b"", b"Intel"));
        assert!(!contains_ascii_token(b"Intel", b""));
    }

    #[test]
    fn identity_consistency_verdict_covers_intel_and_amd_cases() {
        assert_eq!(
            identity_consistency_verdict(UNKNOWN_VENDOR, Some(INTEL_BRAND), Some(true), Some(true)),
            None
        );

        assert_eq!(
            identity_consistency_verdict(INTEL_VENDOR, Some(INTEL_BRAND), Some(true), Some(false)),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(INTEL_VENDOR, Some(INTEL_BRAND), Some(false), Some(true)),
            Some(false)
        );
        assert_eq!(
            identity_consistency_verdict(
                INTEL_VENDOR,
                Some(INTEL_BRAND_AMD_MARKER),
                Some(false),
                Some(false)
            ),
            Some(false)
        );
        assert_eq!(
            identity_consistency_verdict(
                INTEL_VENDOR,
                Some(INTEL_BRAND_AMD64_COINCIDENCE),
                Some(false),
                Some(false)
            ),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(INTEL_VENDOR, None, Some(false), Some(false)),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(INTEL_VENDOR, None, Some(true), None),
            None
        );
        assert_eq!(
            identity_consistency_verdict(INTEL_VENDOR, Some(&EMPTY_BRAND), Some(false), None),
            None
        );

        assert_eq!(
            identity_consistency_verdict(AMD_VENDOR, Some(AMD_BRAND), Some(false), Some(true)),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(AMD_VENDOR, Some(AMD_BRAND), Some(true), Some(false)),
            Some(false)
        );
        assert_eq!(
            identity_consistency_verdict(
                AMD_VENDOR,
                Some(AMD_BRAND_INTEL_MARKER),
                Some(false),
                Some(false)
            ),
            Some(false)
        );
        assert_eq!(
            identity_consistency_verdict(
                AMD_VENDOR,
                Some(AMD_BRAND_INTEL_COINCIDENCE),
                Some(false),
                Some(true)
            ),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(AMD_VENDOR, None, Some(false), None),
            Some(true)
        );
        assert_eq!(
            identity_consistency_verdict(AMD_VENDOR, None, None, Some(true)),
            None
        );
    }

    #[test]
    fn signature_verdict_covers_cases() {
        assert_eq!(signature_verdict(false, 0, EMPTY_VENDOR), Some(true));
        assert_eq!(
            signature_verdict(false, 0x4000_0001, KVM_VENDOR),
            Some(true)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, KVM_VENDOR),
            Some(false)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, VBOX_VENDOR),
            Some(false)
        );
        // Microsoft Hv（Hyper-V/VBS 根分区）直接放行；即使 hypervisor max leaf 异常也不报风险。
        assert_eq!(
            signature_verdict(true, 0x4000_0001, MICROSOFT_HV),
            Some(true)
        );
        assert_eq!(signature_verdict(true, 0, MICROSOFT_HV), Some(true));
        assert_eq!(
            signature_verdict(true, 0x4001_0000, MICROSOFT_HV),
            Some(true)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, *b"MicrosoFt Hv"),
            Some(false)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, EMPTY_VENDOR),
            Some(false)
        );
        assert_eq!(
            signature_verdict(true, 0x4000_0001, [0; VENDOR_LEN]),
            Some(false)
        );
        assert_eq!(signature_verdict(true, 0, KVM_VENDOR), Some(false));
        assert_eq!(
            signature_verdict(true, 0x4001_0000, KVM_VENDOR),
            Some(false)
        );
        assert_eq!(
            signature_verdict(true, 0x4001_0000, [0xFF; VENDOR_LEN]),
            Some(false)
        );
    }

    #[test]
    fn consistency_verdict_covers_cases() {
        assert_eq!(consistency_verdict(false, 0, EMPTY_VENDOR), Some(true));
        assert_eq!(
            consistency_verdict(false, 0x4000_0001, KVM_VENDOR),
            Some(false)
        );
        assert_eq!(
            consistency_verdict(false, 0x4000_0001, UNKNOWN_VENDOR),
            Some(true)
        );
        assert_eq!(
            consistency_verdict(false, 0x4000_0001, [0xFF; VENDOR_LEN]),
            Some(true)
        );
        assert_eq!(consistency_verdict(false, 0, KVM_VENDOR), Some(true));
        assert_eq!(
            consistency_verdict(false, 0x4001_0000, KVM_VENDOR),
            Some(true)
        );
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
    fn vbox_hypervisor_identity_requires_vendor_and_hv1() {
        assert!(vbox_hypervisor_identity_verdict(
            VBOX_VENDOR,
            HYPERVISOR_INTERFACE_HV1
        ));
        assert!(vbox_hypervisor_identity_verdict(
            *b"VBoxVBoxVBox",
            HYPERVISOR_INTERFACE_HV1
        ));
        assert!(!vbox_hypervisor_identity_verdict(
            KVM_VENDOR,
            HYPERVISOR_INTERFACE_HV1
        ));
        assert!(!vbox_hypervisor_identity_verdict(VBOX_VENDOR, 0));
        assert!(!vbox_hypervisor_identity_verdict(
            VBOX_VENDOR,
            HYPERVISOR_INTERFACE_HV1 ^ 1
        ));
        assert!(!vbox_hypervisor_identity_verdict(
            EMPTY_VENDOR,
            HYPERVISOR_INTERFACE_HV1
        ));
        assert!(!vbox_hypervisor_identity_verdict(
            *b"VBoxVBoxVBoX",
            HYPERVISOR_INTERFACE_HV1
        ));
    }

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_public_probe_tokens_verify() {
        if let Some(token) = hypervisor_signature() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
        if let Some(token) = hypervisor_leaf_consistent() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
        if let Some(token) = cpuid_vbox_hypervisor() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
        if let Some(token) = cpuid_virtual_brand() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
        if let Some(token) = cpuid_identity_consistent() {
            assert!(lib_unknown_opaque::verify(token).is_ok());
        }
    }
}
