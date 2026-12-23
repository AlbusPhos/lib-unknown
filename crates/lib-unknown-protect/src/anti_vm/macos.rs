//! macOS 平台虚拟化信号探针。

use lib_unknown_polymorphism::poly;

/// 检查 macOS 是否报告当前进程运行在虚拟化环境中。
///
/// 非 macOS 平台返回 `None`。
#[poly]
pub fn hypervisor_present() -> Option<u64> {
    None
}
