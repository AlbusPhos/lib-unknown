//! x87 浮点语义探针。
//!
//! 所有探针均在用户态执行 x87 指令，不发起系统调用、不分配堆内存、不 panic。
//! 除只读的 `x87_control_word_anomaly` 外，其余探针每次执行前通过 `FXSAVE64`
//! 保存当前线程的 x87/MXCSR 状态，并在异常全部屏蔽的环境中运行，返回前通过
//! `FXRSTOR64` 恢复原状态。仅 x86_64 目标提供实现，其它架构（含 32 位 x86）
//! 返回 `None`。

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

/// 保存当前线程的 x87、MXCSR 与 XMM 等 SSE 状态到 `FXSAVE64` 区域。
#[cfg(target_arch = "x86_64")]
#[poly]
fn save_fx_state(area: &mut FxArea) {
    // SAFETY: `FxArea` 是栈上 512 字节、16 字节对齐的可写内存，满足 `FXSAVE64`
    // 对目标区域大小与对齐的要求，且不与其它引用重叠；`FXSAVE64` 不修改标志。
    unsafe {
        core::arch::asm!(
            "fxsave64 [{}]",
            in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// 从 `FXSAVE64` 快照恢复 x87、MXCSR 与 XMM 等状态。
#[cfg(target_arch = "x86_64")]
#[poly]
fn restore_fx_state(area: &FxArea) {
    // SAFETY: `area` 指向由 `save_fx_state` 写入的 512 字节、16 字节对齐合法
    // 快照，`FXRSTOR64` 仅恢复本线程先前保存的 x87/MXCSR/XMM 状态，不访问其它
    // 内存。块内声明了全部 x87 栈与 XMM0-15 改写，入口/出口 x87 栈均为空；
    // 调用方不得依赖被恢复的 XMM 寄存器值。
    unsafe {
        core::arch::asm!(
            "fxrstor64 [{}]",
            in(reg) area.0.as_ptr(),
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            out("xmm7") _,
            out("xmm8") _,
            out("xmm9") _,
            out("xmm10") _,
            out("xmm11") _,
            out("xmm12") _,
            out("xmm13") _,
            out("xmm14") _,
            out("xmm15") _,
            options(nostack),
        );
    }
}

/// 将 MXCSR 置为默认全屏蔽状态，避免执行期间受调用方 SSE 异常配置影响。
#[cfg(target_arch = "x86_64")]
#[poly]
fn mask_mxcsr() {
    let mxcsr: u32 = MXCSR_DEFAULT;
    // SAFETY: `mxcsr` 是 4 字节对齐的局部变量，`MXCSR_DEFAULT` 仅设置已定义位
    // 并屏蔽全部 SSE 异常；`ldmxcsr` 会改写 MXCSR 异常标志，不声明
    // `preserves_flags`；原 MXCSR 已由 `save_fx_state` 保存并将恢复。
    unsafe {
        core::arch::asm!(
            "ldmxcsr dword ptr [{}]",
            in(reg) &mxcsr,
            options(nostack),
        );
    }
}

/// 只读读取当前线程的 x87 控制字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn read_x87_control_word() -> u16 {
    let mut cw: u16 = 0;
    // SAFETY: `cw` 是本栈帧内 2 字节对齐的可写栈槽，`fnstcw` 只向该栈槽写入
    // 当前线程的 x87 控制字，不修改 x87 状态、不访问其它内存。
    unsafe {
        core::arch::asm!(
            "fnstcw word ptr [{cw}]",
            cw = in(reg) &mut cw,
            options(nostack, preserves_flags),
        );
    }
    cw
}

/// 判断 x87 控制字是否命中明确的异常初值（全零控制字 `0x0000`）。
#[cfg(target_arch = "x86_64")]
#[poly]
fn control_word_is_anomalous(cw: u16) -> bool {
    cw == 0
}

/// 判断 80 位结果是否为 x87 real indefinite（`0xc000000000000000:0xffff`）。
#[cfg(target_arch = "x86_64")]
#[poly]
fn is_real_indefinite(value: &Fp80) -> bool {
    value.mantissa == REAL_INDEFINITE_MANTISSA && value.exponent == REAL_INDEFINITE_EXPONENT
}

/// 判断 `FSIN`/`FCOS` 无效操作是否返回 real indefinite、置位 `IE` 且清除 `C2`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn is_trig_invalid_indefinite_result(value: &Fp80, status: u16) -> bool {
    is_real_indefinite(value) && (status & SW_IE) != 0 && (status & SW_C2) == 0
}

/// 判断 `FSQRT(-1)` 无效操作是否返回 real indefinite 且置位 `IE`。
///
/// Intel SDM 中 `FSQRT` 的 `C0/C2/C3` 为 undefined，因此忽略 `C2`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn is_sqrt_invalid_indefinite_result(value: &Fp80, status: u16) -> bool {
    is_real_indefinite(value) && (status & SW_IE) != 0
}

/// 判断 x87 栈异常状态字是否同时置位 `IE` 与 `SF`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn has_stack_fault_flags(status: u16) -> bool {
    (status & SW_IE) != 0 && (status & SW_SF) != 0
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
    // 异常全屏蔽的控制字 `0x037f` 运行，单元素压栈后 `fstp` 弹栈保持 x87 栈为空；
    // 入口与出口 x87 栈均为空且已声明全部 st clobber；调用方已保存原
    // x87/MXCSR 状态并在之后统一恢复。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{input}]",
            "fsin",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            cw = in(reg) &cw,
            input = in(reg) &input,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
        );
    }
    (output, status)
}

/// 在屏蔽异常并复位的 x87 环境中执行一次 `FCOS`，返回结果与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fcos_once(exponent: u16) -> (Fp80, u16) {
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
    // 异常全屏蔽的控制字 `0x037f` 运行，单元素压栈后 `fstp` 弹栈保持 x87 栈为空；
    // 入口与出口 x87 栈均为空且已声明全部 st clobber；调用方已保存原
    // x87/MXCSR 状态并在之后统一恢复。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{input}]",
            "fcos",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            cw = in(reg) &cw,
            input = in(reg) &input,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
        );
    }
    (output, status)
}

/// 在屏蔽异常并复位的 x87 环境中执行一次 `FSQRT(-1.0)`，返回结果与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fsqrt_neg_one_once() -> (Fp80, u16) {
    let input = Fp80 {
        mantissa: 0x8000_0000_0000_0000,
        exponent: 0xbfff,
    };
    let mut output = Fp80 {
        mantissa: 0,
        exponent: 0,
    };
    let mut status: u16 = 0;
    let cw: u16 = 0x037f;
    // SAFETY: 所有操作数均指向本栈帧内有效且对齐的内存；先 `fninit` 并以
    // 异常全屏蔽的控制字 `0x037f` 运行，单元素压栈后 `fstp` 弹栈保持 x87 栈为空；
    // 入口与出口 x87 栈均为空且已声明全部 st clobber；调用方已保存原
    // x87/MXCSR 状态并在之后统一恢复。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{input}]",
            "fsqrt",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            cw = in(reg) &cw,
            input = in(reg) &input,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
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
    // 结果经 `fstp` 弹出，残留除数再经 `fstp st(0)` 弹出，使 x87 栈为空；入口
    // 与出口 x87 栈均为空且已声明全部 st clobber；调用方已保存并在之后恢复原
    // x87/MXCSR 状态。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld tbyte ptr [{divisor}]",
            "fld tbyte ptr [{dividend}]",
            "fprem",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            "fstp st(0)",
            cw = in(reg) &cw,
            divisor = in(reg) &divisor,
            dividend = in(reg) &dividend,
            output = in(reg) &mut output,
            sw = in(reg) &mut status,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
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
    // 读取状态字并弹出 ST(0) 后 `fninit` 复位 x87 栈；入口与出口 x87 栈均为空
    // 且已声明全部 st clobber；调用方将统一恢复原 x87/MXCSR 状态。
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
            "fninit",
            cw = in(reg) &cw,
            sw = in(reg) &mut status,
            output = in(reg) &mut output,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
        );
    }
    (output, status)
}

/// 在屏蔽异常并复位的 x87 环境中从空栈弹出一次，返回弹出值与状态字。
#[cfg(target_arch = "x86_64")]
#[poly]
fn stack_underflow_once() -> (Fp80, u16) {
    let mut output = Fp80 {
        mantissa: 0,
        exponent: 0,
    };
    let mut status: u16 = 0;
    let cw: u16 = 0x037f;
    // SAFETY: 所有操作数均指向本栈帧内有效且对齐的内存；`fninit` 与异常全屏蔽
    // 控制字后 `fld1` 压入单值并经一次 `fstp st(0)` 弹出，第二次 `fstp st(0)`
    // 在空栈上触发下溢；`fnstsw` 读取状态字，按复现顺序再 `fstp` 到栈槽并由
    // `fninit` 复位 x87 栈；入口与出口 x87 栈均为空且已声明全部 st clobber；
    // 调用方将统一恢复原 x87/MXCSR 状态。
    unsafe {
        core::arch::asm!(
            "fninit",
            "fldcw word ptr [{cw}]",
            "fld1",
            "fstp st(0)",
            "fstp st(0)",
            "fnstsw word ptr [{sw}]",
            "fstp tbyte ptr [{output}]",
            "fninit",
            cw = in(reg) &cw,
            sw = in(reg) &mut status,
            output = in(reg) &mut output,
            out("st(0)") _,
            out("st(1)") _,
            out("st(2)") _,
            out("st(3)") _,
            out("st(4)") _,
            out("st(5)") _,
            out("st(6)") _,
            out("st(7)") _,
            options(nostack),
        );
    }
    (output, status)
}

/// 保存现场后判定 `FSIN(±∞)`、`FCOS(±∞)` 与 `FSQRT(-1)` 的 x87 无效语义。
///
/// `FSIN`/`FCOS` 要求 `IE=1` 且 `C2=0`；`FSQRT` 的 `C2` 为 undefined，忽略。
#[cfg(target_arch = "x86_64")]
#[poly]
fn fsin_inf_x86_64() -> bool {
    let mut saved = FxArea([0u8; 512]);
    save_fx_state(&mut saved);
    mask_mxcsr();
    let (positive_sin, positive_sin_status) = fsin_once(0x7fff);
    let (negative_sin, negative_sin_status) = fsin_once(0xffff);
    let (positive_cos, positive_cos_status) = fcos_once(0x7fff);
    let (negative_cos, negative_cos_status) = fcos_once(0xffff);
    let (sqrt_neg_one, sqrt_neg_one_status) = fsqrt_neg_one_once();
    restore_fx_state(&saved);

    is_trig_invalid_indefinite_result(&positive_sin, positive_sin_status)
        && is_trig_invalid_indefinite_result(&negative_sin, negative_sin_status)
        && is_trig_invalid_indefinite_result(&positive_cos, positive_cos_status)
        && is_trig_invalid_indefinite_result(&negative_cos, negative_cos_status)
        && is_sqrt_invalid_indefinite_result(&sqrt_neg_one, sqrt_neg_one_status)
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

/// 保存现场后判定 x87 栈上溢与空栈弹出下溢时的状态字与写入值。
#[cfg(target_arch = "x86_64")]
#[poly]
fn stack_overflow_x86_64() -> bool {
    let mut saved = FxArea([0u8; 512]);
    save_fx_state(&mut saved);
    mask_mxcsr();
    let (overflow_value, overflow_status) = stack_overflow_once();
    let (_underflow_value, underflow_status) = stack_underflow_once();
    restore_fx_state(&saved);

    let overflow_ok = is_real_indefinite(&overflow_value)
        && has_stack_fault_flags(overflow_status)
        && (overflow_status & SW_C1) != 0;
    overflow_ok && has_stack_fault_flags(underflow_status)
}

/// 检查 x87 无效操作 `FSIN(±∞)`、`FCOS(±∞)` 与 `FSQRT(-1)` 的规范化语义。
///
/// 规范要求上述无效操作在异常屏蔽下返回 real indefinite
/// （`0xc000000000000000:0xffff`）且状态字 `IE=1`；其中 `FSIN(±∞)` 与
/// `FCOS(±∞)` 还要求 `C2=0`，而 Intel SDM 中 `FSQRT` 的 `C0/C2/C3` 为
/// undefined，故 `FSQRT(-1)` 忽略 `C2`。仅当全部子检查均满足时才判定通过；
/// 若实现原样返回 ±∞、未置 `IE` 或对 `FSIN`/`FCOS` 多置 `C2`，令牌为
/// `false`。探针在异常屏蔽的环境中执行，返回前恢复调用方的 x87/MXCSR 状态。
/// 仅 x86_64 目标提供实现，其它目标（含 32 位 x86）返回 `None`。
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

/// 检查 x87 栈上溢与空栈弹出下溢时是否正确设置异常状态。
///
/// 上溢：连续 8 次 `fld1` 填满 x87 栈后第 9 次 `fld1` 在异常屏蔽下应置状态字
/// `IE=1`、`SF=1`、`C1=1`，并将 ST(0) 写为 real indefinite
/// （`0xc000000000000000:0xffff`）。下溢：压入并弹出一个 `1.0` 后从空栈再弹出
/// 一次，应置状态字 `IE=1` 与 `SF=1`（不要求 `C1`，原生该位为 0）。仅当上溢与
/// 下溢两个子检查都通过时才判定通过。探针在异常屏蔽的环境中执行，返回前恢复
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

/// 检查当前线程 x87 控制字是否处于明确异常初值。
///
/// 通过 `FNSTCW` 只读读取当前线程的 x87 控制字。仅将全零控制字 `0x0000`
/// 视为异常：部分模拟器（如 Unicorn 2.1.4）默认控制字为 `0x0000`，而原生
/// x86_64 与 QEMU 11.1.3 默认为 `0x037f`。合法的 24/53/64 位精度及异常掩码
/// 配置（例如 `0x007f`、`0x027f`、`0x037f`）不会被判为风险，以降低应用主动
/// 调整控制字时的误报。校验令牌为 `true` 表示控制字非零，`false` 表示控制字
/// 为 `0x0000`（命中本探针定义的异常初值）。
///
/// 本探针是初始/异常控制字探针；若应用主动将控制字配置为 `0x0000`，结果会
/// 反映该配置而非运行环境异常。探针只读取控制字，不修改 x87/MXCSR 状态。
/// 仅 x86_64 目标提供实现，其它目标（含 32 位 x86）返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn x87_control_word_anomaly() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let cw = read_x87_control_word();
        Some(crate::step_token(!control_word_is_anomalous(cw)))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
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
        // SAFETY: `fninit` 复位 x87 栈与控制字，`fldcw`/`ldmxcsr` 的操作数均指向
        // 本栈帧内对齐的局部变量；控制字保持全部 x87 异常屏蔽，MXCSR 保持全部
        // SSE 异常屏蔽，仅改变 PC 与舍入模式，使状态与默认值不同。入口与出口
        // x87 栈均为空且已声明全部 st clobber；测试结束前会用 `restore_fx_state`
        // 恢复原状态。
        unsafe {
            core::arch::asm!(
                "fninit",
                "fldcw word ptr [{cw}]",
                "ldmxcsr dword ptr [{mxcsr}]",
                "fld1",
                "mov rax, 0x1122334455667788",
                "movq xmm0, rax",
                "movq xmm15, rax",
                cw = in(reg) &cw,
                mxcsr = in(reg) &mxcsr,
                out("rax") _,
                out("xmm0") _,
                out("xmm15") _,
                out("st(0)") _,
                out("st(1)") _,
                out("st(2)") _,
                out("st(3)") _,
                out("st(4)") _,
                out("st(5)") _,
                out("st(6)") _,
                out("st(7)") _,
                options(nostack),
            );
        }
    }

    /// 比较两个 `FXSAVE64` 快照的区域 `[0..416]`（x87/MXCSR + XMM0-15）。
    #[poly]
    fn x87_mxcsr_equal(left: &FxArea, right: &FxArea) -> bool {
        left.0[..416] == right.0[..416]
    }

    #[test]
    fn control_word_classifier_flags_only_zero() {
        assert!(control_word_is_anomalous(0x0000));
        assert!(!control_word_is_anomalous(0x037f));
        assert!(!control_word_is_anomalous(0x007f));
        assert!(!control_word_is_anomalous(0x027f));
    }

    #[test]
    fn invalid_indefinite_classifier_requires_ie_and_cleared_c2() {
        let indefinite = Fp80 {
            mantissa: REAL_INDEFINITE_MANTISSA,
            exponent: REAL_INDEFINITE_EXPONENT,
        };
        assert!(is_trig_invalid_indefinite_result(&indefinite, SW_IE));
        assert!(!is_trig_invalid_indefinite_result(&indefinite, 0));
        assert!(!is_trig_invalid_indefinite_result(
            &indefinite,
            SW_IE | SW_C2
        ));
        let infinity = Fp80 {
            mantissa: 0x8000_0000_0000_0000,
            exponent: 0x7fff,
        };
        assert!(!is_trig_invalid_indefinite_result(&infinity, SW_IE));
    }

    #[test]
    fn sqrt_invalid_indefinite_classifier_ignores_c2() {
        let indefinite = Fp80 {
            mantissa: REAL_INDEFINITE_MANTISSA,
            exponent: REAL_INDEFINITE_EXPONENT,
        };
        assert!(is_sqrt_invalid_indefinite_result(&indefinite, SW_IE));
        assert!(is_sqrt_invalid_indefinite_result(
            &indefinite,
            SW_IE | SW_C2
        ));
        assert!(!is_sqrt_invalid_indefinite_result(&indefinite, 0));
        assert!(!is_sqrt_invalid_indefinite_result(&indefinite, SW_C2));
        let infinity = Fp80 {
            mantissa: 0x8000_0000_0000_0000,
            exponent: 0x7fff,
        };
        assert!(!is_sqrt_invalid_indefinite_result(&infinity, SW_IE));
    }

    #[test]
    fn stack_fault_classifier_requires_ie_and_sf() {
        assert!(has_stack_fault_flags(0x0841));
        assert!(has_stack_fault_flags(0x0041));
        assert!(!has_stack_fault_flags(0x0800));
        assert!(!has_stack_fault_flags(0x0001));
        assert!(!has_stack_fault_flags(0x0040));
    }

    #[test]
    fn probes_return_verifiable_tokens() {
        for token in [
            fsin_inf(),
            fprem_pc(),
            stack_overflow(),
            x87_control_word_anomaly(),
        ] {
            let token = token.expect("x86_64 x87 probe must be decidable");
            assert!(verify(token).is_ok());
        }
    }

    #[test]
    #[ignore = "requires a native, SDM-compliant x86_64 host (not QEMU/Unicorn)"]
    fn native_probes_pass_on_compliant_host() {
        for token in [
            fsin_inf(),
            fprem_pc(),
            stack_overflow(),
            x87_control_word_anomaly(),
        ] {
            let token = token.expect("x86_64 x87 probe must be decidable");
            assert!(verify(token).expect("x87 probe token must verify").0);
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

        let token_cw = x87_control_word_anomaly();
        let mut after_cw = FxArea([0u8; 512]);
        save_fx_state(&mut after_cw);

        restore_fx_state(&original);

        for token in [token_fsin, token_fprem, token_stack, token_cw] {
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
        assert!(
            x87_mxcsr_equal(&after_cw, &expected),
            "x87_control_word_anomaly modified x87/MXCSR state"
        );
    }
}

#[cfg(all(test, not(target_arch = "x86_64")))]
mod tests_non_x86_64 {
    use super::*;

    #[test]
    fn probes_return_none_off_x86_64() {
        assert!(fsin_inf().is_none());
        assert!(fprem_pc().is_none());
        assert!(stack_overflow().is_none());
        assert!(x87_control_word_anomaly().is_none());
    }
}
