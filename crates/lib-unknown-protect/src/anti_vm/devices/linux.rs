//! Linux / Android PCI sysfs 探针。

use lib_unknown_polymorphism::poly;

/// 枚举 sysfs PCI 设备并匹配精确虚拟设备 ID。
#[poly]
pub(super) fn pci_virtual_device() -> Option<u64> {
    None
}
