//! AArch64 Linux/Android 设备树 hypervisor 探针。

use lib_unknown_polymorphism::poly;

/// 检查设备树 hypervisor 节点或虚拟平台 compatible 标识。
#[poly]
pub(super) fn arm64_dt_hypervisor() -> Option<u64> {
    None
}
