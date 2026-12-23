//! x86/x86_64 CPUID hypervisor 探针。

use lib_unknown_polymorphism::poly;

/// 检查 CPUID 是否暴露 hypervisor 签名。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn hypervisor_signature() -> Option<u64> {
    None
}

/// 检查 CPUID hypervisor 位与 hypervisor 叶是否自洽。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn hypervisor_leaf_consistent() -> Option<u64> {
    None
}
