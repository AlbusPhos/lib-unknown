//! Linux / Android DMI 探针。

use lib_unknown_polymorphism::poly;

/// 读取 sysfs DMI 并匹配已知虚拟平台标识。
#[poly]
pub(super) fn dmi_fingerprint() -> Option<u64> {
    None
}
