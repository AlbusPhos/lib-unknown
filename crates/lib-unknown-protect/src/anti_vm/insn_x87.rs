//! x87 浮点语义探针。

use lib_unknown_polymorphism::poly;

/// 检查 x87 `FSIN(±∞)` 是否按规范返回 indefinite 并设置 invalid 异常位。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn fsin_inf() -> Option<u64> {
    None
}

/// 检查 x87 `FPREM` 结果是否不受精度控制字段影响。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn fprem_pc() -> Option<u64> {
    None
}

/// 检查 x87 栈上溢时是否正确设置异常状态并写入 indefinite。
///
/// 非 x86/x86_64 平台返回 `None`。
#[poly]
pub fn stack_overflow() -> Option<u64> {
    None
}
