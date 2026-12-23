//! Linux/Android `/sys/hypervisor/type` 探针。

use lib_unknown_polymorphism::poly;

/// 读取 `/sys/hypervisor/type` 并检查是否暴露 hypervisor 类型。
#[poly]
pub(super) fn sysfs_hypervisor_type() -> Option<u64> {
    None
}
