//! AArch64 指令语义探针。

use lib_unknown_polymorphism::poly;

/// 检查 AArch64 LSE 窄宽度有符号 min/max 的比较语义。
///
/// 非 AArch64 或缺少 LSE 特性支持时返回 `None`。
#[poly]
pub fn lse_signed_minmax() -> Option<u64> {
    None
}
