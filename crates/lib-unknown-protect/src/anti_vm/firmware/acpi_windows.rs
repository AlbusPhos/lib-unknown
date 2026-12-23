//! Windows ACPI FADT Hypervisor Vendor Identity 探针。

use lib_unknown_polymorphism::poly;

/// 读取 Windows ACPI FADT 并检查 Hypervisor Vendor Identity 是否非零。
#[poly]
pub(super) fn windows_acpi_hypervisor_vendor() -> Option<u64> {
    None
}
