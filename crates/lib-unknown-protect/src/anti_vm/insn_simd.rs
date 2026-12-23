//! x86/x86_64 SIMD 语义探针。

use lib_unknown_polymorphism::poly;

/// 检查 VEX 三操作数标量 SSE 指令是否遵循正确源操作数语义。
///
/// 非 x86/x86_64 或不支持 AVX 时返回 `None`。
#[poly]
pub fn vex_three_operand() -> Option<u64> {
    None
}

/// 检查 `VMINSS` 在 MXCSR.DAZ 置位时是否正确处理 denormal 输入。
///
/// 非 x86/x86_64 或不支持 AVX 时返回 `None`。
#[poly]
pub fn vminss_daz() -> Option<u64> {
    None
}
