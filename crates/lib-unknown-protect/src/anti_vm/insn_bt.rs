//! x86/x86_64 BT 家族标志保留探针。

use lib_unknown_polymorphism::poly;

/// 检查 `BT` 家族是否保留前序指令留下的定义明确标志。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn bt_flags() -> Option<u64> {
    None
}
