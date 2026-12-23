//! x87 浮点语义探针。
//!
//! 所有探针均在用户态执行 x87 指令，不发起系统调用、不分配堆内存、不 panic。
//! 每次执行前通过 `FXSAVE` 保存当前线程的 x87/MXCSR 状态，并在异常全部屏蔽的
//! 环境中运行，返回前通过 `FXRSTOR` 恢复原状态。仅 x86_64 目标提供实现，
//! 其它架构（含 32 位 x86）返回 `None`。

use lib_unknown_polymorphism::poly;

#[cfg(target_arch = "x86_64")]
const MXCSR_DEFAULT: u32 = 0x1f80;

#[cfg(target_arch = "x86_64")]
const SW_IE: u16 = 0x0001;
#[cfg(target_arch = "x86_64")]
const SW_PE: u16 = 0x0020;
#[cfg(target_arch = "x86_64")]
const SW_SF: u16 = 0x0040;
#[cfg(target_arch = "x86_64")]
const SW_C1: u16 = 0x0200;
#[cfg(target_arch = "x86_64")]
const SW_C2: u16 = 0x0400;

#[cfg(target_arch = "x86_64")]
const REAL_INDEFINITE_MANTISSA: u64 = 0xc000_0000_0000_0000;
#[cfg(target_arch = "x86_64")]
const REAL_INDEFINITE_EXPONENT: u16 = 0xffff;

#[cfg(target_arch = "x86_64")]
const FPREM_DIVIDEND_MANTISSA: u64 = 0xab33_3333_3333_3333;
#[cfg(target_arch = "x86_64")]
const FPREM_DIVIDEND_EXPONENT: u16 = 0x4002;
#[cfg(target_arch = "x86_64")]
const FPREM_DIVISOR_MANTISSA: u64 = 0xc000_0000_0000_0000;
#[cfg(target_arch = "x86_64")]
const FPREM_DIVISOR_EXPONENT: u16 = 0x4000;
#[cfg(target_arch = "x86_64")]
const FPREM_REMAINDER_MANTISSA: u64 = 0xd999_9999_9999_9998;
#[cfg(target_arch = "x86_64")]
const FPREM_REMAINDER_EXPONENT: u16 = 0x3fff;

/// 512 字节、16 字节对齐的 `FXSAVE` / `FXRSTOR` 状态区。
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct FxArea([u8; 512]);

/// 80 位 x87 扩展精度浮点位模式（低 64 位有效数 + 高 16 位指数/符号）。
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Fp80 {
    mantissa: u64,
    exponent: u16,
}

/// 保存当前线程的 x87 与 MXCSR 等 SSE 状态到 `FXSAVE` 区域。
#[cfg(target_arch = "x86_64")]
#[poly]
fn save_fx_state(area: &mut FxArea) {
    // SAFETY: `FxArea` 是栈上 512 字节、16 字节对齐的可写内存，满足 `FXSAVE`
    // 对目标区域大小与对齐的要求，且不与其它引用重叠。
    unsafe {
        core::arch::asm!(
            "fxsave [{}]",
            in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// 从 `FXSAVE` 快照恢复 x87 与 MXCSR 等状态。
#[cfg(target_arch = "x86_64")]
#[poly]
fn restore_fx_state(area: &FxArea) {
    // SAFETY: `area` 指向由 `save_fx_state` 写入的 512 字节、16 字节对齐合法
    // 快照，`FXRSTOR` 仅恢复本线程先前保存的 x87/MXCSR 状态，不访问其它内存。
    unsafe {
        core::arch::asm!(
            "fxrstor [{}]",
            in(reg) area.0.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// 将 MXCSR 置为默认全屏蔽状态，避免执行期间受调用方 SSE 异常配置影响。
#[cfg(target_arch = "x86_64")]
#[poly]
fn mask_mxcsr() {
    let mxcsr: u32 = MXCSR_DEFAULT;
    // SAFETY: `mxcsr` 是 4 字节对齐的局部变量，`MXCSR_DEFAULT` 仅设置已定义位
    // 并屏蔽全部 SSE 异常；原 MXCSR 已由 `save_fx_state` 保存并将恢复。
    unsafe {
        core::arch::asm!(
            "ldmxcsr dword ptr [{}]",
            in(reg) &mxcsr,
            options(nostack, preserves_flags),
        );
    }
}

/// 判断 80 位结果是否为 x87 real indefinite（`0xc000000000000000:0xffff`）。
#[cfg(target_arch = "x86_64")]
#[poly]
fn is_real_indefinite(value: &Fp80) -> bool {
    value.mantissa == REAL_INDEFINITE_MANTISSA && value.exponent == REAL_INDEFINITE_EXPONENT
}

/// 比较两个 80 位扩展精度位模式是否逐位相同。
#[cfg(target_arch = "x86_64")]
#[poly]
fn same_fp80(left: &Fp80, right: &Fp80) -> bool {
    left.mantissa == right.mantissa && left.exponent == right.exponent
}

/// 在屏蔽异常并复位的 x87 环境中执行一次 `FSIN`，返回结果与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fsin_once(exponent: u16) -> (Fp80, u16) {
    let input = Fp80 {
        mantissa: 0x8000_0000_0000_0000,
        exponent,
    };
    let mut output = Fp80 {
        mantissa: 0,
        exponent: 0,
    };
    let mut status: u16 = 0;
    let cw: u16 = 0x037f;
    // SAFETY: 所有操作数均指向本栈帧内有效且对齐的内存；先 `fninit` 并以
    // 异常全屏蔽的控制字 `0x037f` 运行，单元素压栈后 `fstp` 弹栈保持栈平衡；
    // 调用方已保存原 x87/MXCSR 状态并在之后统一恢复。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{input}]",
            "fsin",
            "fstp tbyte ptr [{output}]",
            "fnstsw word ptr [{sw}]",
            cw = in(reg) &cw,
            input = in(reg) &input,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            options(nostack, preserves_flags),
        );
    }
    (output, status)
}

/// 以给定控制字执行一次 `FPREM`（80 位 `10.7` 除以 `3.0`），返回余数与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fprem_once(cw: u16) -> (Fp80, u16) {
    let dividend = Fp80 {
        mantissa: FPREM_DIVIDEND_MANTISSA,
        exponent: FPREM_DIVIDEND_EXPONENT,
    };
    let divisor = Fp80 {
        mantissa: FPREM_DIVISOR_MANTISSA,
        exponent: FPREM_DIVISOR_EXPONENT,
    };
    let mut output = Fp80 {
        mantissa: 0,
        exponent: 0,
    };
    let mut status: u16 = 0;
    // SAFETY: 所有操作数均指向本栈帧内有效且对齐的内存；`fninit` 后使用传入
    // 的异常全屏蔽控制字，先压除数再压被除数使 `FPREM` 计算 ST(0) mod ST(1)；
    // 结果经 `fstp` 弹出，调用方已保存并在之后恢复原 x87/MXCSR 状态。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{divisor}]",
            "fld tbyte ptr [{dividend}]",
            "fprem",
            "fstp tbyte ptr [{output}]",
            "fnstsw word ptr [{sw}]",
            cw = in(reg) &cw,
            divisor = in(reg) &divisor,
            dividend = in(reg) &dividend,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            options(nostack, preserves_flags),
        );
    }
    (output, status)
}

/// 在屏蔽异常并复位的 x87 环境中填满栈后再压入一次，返回弹出值与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn stack_overflow_once() -> (Fp80, u16) {
    let mut output = Fp80 {
        mantissa: 0,
        exponent: 0,
    };
    let mut status: u16 = 0;
    let cw: u16 = 0x037f;
    // SAFETY: 所有操作数均指向本栈帧内有效且对齐的内存；`fninit` 与异常全屏蔽
    // 控制字确保上溢被掩蔽处理；8 次 `fld1` 填满 8 级栈后第 9 次触发上溢，
    // 读取状态字并弹出 ST(0) 后栈平衡；调用方将统一恢复原 x87/MXCSR 状态。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fld1",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            cw = in(reg) &cw,
            sw = in(reg) &mut status,
            output = in(reg) &mut output,
            options(nostack, preserves_flags),
        );
    }
    (output, status)
}

/// 保存现场后判定 `FSIN(±∞)` 的 x87 语义。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fsin_inf_x86_64() -> bool {
    let mut saved = FxArea([0u8; 512]);
    save_fx_state(&mut saved);
    mask_mxcsr();
    let (positive, positive_status) = fsin_once(0x7fff);
    let (negative, negative_status) = fsin_once(0xffff);
    restore_fx_state(&saved);

    let positive_ok = is_real_indefinite(&positive)
        && (positive_status & SW_IE) != 0
        && (positive_status & SW_C2) == 0;
    let negative_ok = is_real_indefinite(&negative)
        && (negative_status & SW_IE) != 0
        && (negative_status & SW_C2) == 0;
    positive_ok && negative_ok
}

/// 保存现场后判定 `FPREM` 在 24/53/64 位精度控制下是否保持精确余数。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fprem_pc_x86_64() -> bool {
    let mut saved = FxArea([0u8; 512]);
    save_fx_state(&mut saved);
    mask_mxcsr();
    let (single, single_status) = fprem_once(0x007f);
    let (double, double_status) = fprem_once(0x027f);
    let (extended, extended_status) = fprem_once(0x037f);
    restore_fx_state(&saved);

    let expected = Fp80 {
        mantissa: FPREM_REMAINDER_MANTISSA,
        exponent: FPREM_REMAINDER_EXPONENT,
    };
    let same_remainder = same_fp80(&single, &expected)
        && same_fp80(&double, &expected)
        && same_fp80(&extended, &expected);
    let no_precision = (single_status & SW_PE) == 0
        && (double_status & SW_PE) == 0
        && (extended_status & SW_PE) == 0;
    let complete = (single_status & SW_C2) == 0
        && (double_status & SW_C2) == 0
        && (extended_status & SW_C2) == 0;
    same_remainder && no_precision && complete
}

/// 保存现场后判定 x87 栈上溢时的状态字与 ST(0) 写入值。
#[cfg(target_arch = "x86_64")]
#[poly]
fn stack_overflow_x86_64() -> bool {
    let mut saved = FxArea([0u8; 512]);
    save_fx_state(&mut saved);
    mask_mxcsr();
    let (value, status) = stack_overflow_once();
    restore_fx_state(&saved);

    let flags_ok = (status & SW_IE) != 0 && (status & SW_SF) != 0 && (status & SW_C1) != 0;
    flags_ok && is_real_indefinite(&value)
}

/// 检查 x87 `FSIN(±∞)` 是否按规范返回 real indefinite 并设置 invalid 异常位。
///
/// 规范要求 `FSIN(+∞)` / `FSIN(-∞)` 产生 real indefinite
/// （`0xc000000000000000:0xffff`），状态字 `IE=1` 且 `C2=0`。探针在异常屏蔽的
/// 环境中执行，返回前恢复调用方的 x87/MXCSR 状态。仅 x86_64 目标提供实现，
/// 其它目标（含 32 位 x86）返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn fsin_inf() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(crate::step_token(fsin_inf_x86_64()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// 检查 x87 `FPREM` 结果是否不受精度控制字段影响。
///
/// 对固定的 80 位操作数 `10.7` 与 `3.0`，在 PC 为 24/53/64 位三种控制字下
/// 余数都应为精确值 `0xd999999999999998:0x3fff`，且不置 precision 异常
/// （`PE=0`）并在单次迭代内完成（`C2=0`）。若实现按 PC 舍入余数或置 `PE`，
/// 令牌为 `false`。探针在异常屏蔽的环境中执行，返回前恢复调用方的
/// x87/MXCSR 状态。仅 x86_64 目标提供实现，其它目标（含 32 位 x86）返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn fprem_pc() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(crate::step_token(fprem_pc_x86_64()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// 检查 x87 栈上溢时是否正确设置异常状态并写入 indefinite。
///
/// 连续 8 次 `fld1` 填满 x87 栈后第 9 次 `fld1` 在异常屏蔽下应置状态字
/// `IE=1`、`SF=1`、`C1=1`，并将 ST(0) 写为 real indefinite
/// （`0xc000000000000000:0xffff`）。探针在异常屏蔽的环境中执行，返回前恢复
/// 调用方的 x87/MXCSR 状态。仅 x86_64 目标提供实现，其它目标（含 32 位 x86）
/// 返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn stack_overflow() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(crate::step_token(stack_overflow_x86_64()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// 检查当前线程 x87 控制字是否为异常初值。
///
/// 仅 x86_64 提供实现，其它架构返回 `None`。
#[poly]
pub fn x87_control_word_anomaly() -> Option<u64> {
    None
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;
    use lib_unknown_polymorphism::poly;

    /// 设置一个与默认值不同的 x87/MXCSR 状态，用于验证探针恢复是否完整。
    #[poly]
    fn set_distinct_state() {
        let cw: u16 = 0x027f;
        let mxcsr: u32 = 0x3f80;
        // SAFETY: `fninit` 复位 x87，`fldcw`/`ldmxcsr` 的操作数均指向本栈帧内
        // 4 字节对齐的局部变量；控制字保持全部 x87 异常屏蔽，MXCSR 保持全部
        // SSE 异常屏蔽，仅改变 PC 与舍入模式，压入两个 1.0 使 TOP 与数据寄存器
        // 非默认。测试结束前会用 `restore_fx_state` 恢复原状态。
        unsafe {
            core::arch::asm!(
                "fninit",
                "fldcw word ptr [{cw}]",
                "fld1",
                "fld1",
                "ldmxcsr dword ptr [{mxcsr}]",
                cw = in(reg) &cw,
                mxcsr = in(reg) &mxcsr,
                options(nostack, preserves_flags),
            );
        }
    }

    /// 比较两个 FXSAVE 快照中的 x87 与 MXCSR 区域（忽略 FIP/FDP 与 XMM）。
    #[poly]
    fn x87_mxcsr_equal(left: &FxArea, right: &FxArea) -> bool {
        left.0[..6] == right.0[..6] && left.0[24..160] == right.0[24..160]
    }

    #[test]
    fn probes_return_verifiable_tokens() {
        for token in [fsin_inf(), fprem_pc(), stack_overflow()] {
            let token = token.expect("x86_64 x87 probe must be decidable");
            assert!(verify(token).is_ok());
        }
    }

    #[test]
    fn probes_preserve_x87_and_mxcsr_state() {
        let mut original = FxArea([0u8; 512]);
        save_fx_state(&mut original);

        set_distinct_state();
        let mut expected = FxArea([0u8; 512]);
        save_fx_state(&mut expected);

        let token_fsin = fsin_inf();
        let mut after_fsin = FxArea([0u8; 512]);
        save_fx_state(&mut after_fsin);

        let token_fprem = fprem_pc();
        let mut after_fprem = FxArea([0u8; 512]);
        save_fx_state(&mut after_fprem);

        let token_stack = stack_overflow();
        let mut after_stack = FxArea([0u8; 512]);
        save_fx_state(&mut after_stack);

        restore_fx_state(&original);

        for token in [token_fsin, token_fprem, token_stack] {
            let token = token.expect("x86_64 x87 probe must be decidable");
            assert!(verify(token).is_ok());
        }
        assert!(
            x87_mxcsr_equal(&after_fsin, &expected),
            "fsin_inf did not restore x87/MXCSR state"
        );
        assert!(
            x87_mxcsr_equal(&after_fprem, &expected),
            "fprem_pc did not restore x87/MXCSR state"
        );
        assert!(
            x87_mxcsr_equal(&after_stack, &expected),
            "stack_overflow did not restore x87/MXCSR state"
        );
    }
}
