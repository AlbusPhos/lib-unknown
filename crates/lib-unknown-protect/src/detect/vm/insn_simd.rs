//! x86_64 SIMD 语义探针。

use lib_unknown_polymorphism::poly;

#[cfg(target_arch = "x86_64")]
const VEX_ADDSS_EXPECTED: u32 = 0x4040_0000;

#[cfg(target_arch = "x86_64")]
const SEVEN_F32_BITS: u32 = 0x40e0_0000;

#[cfg(target_arch = "x86_64")]
const ONE_F32_BITS: u32 = 0x3f80_0000;

#[cfg(target_arch = "x86_64")]
const TWO_F32_BITS: u32 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const MXCSR_MASK_ALL_DAZ: u32 = 0x1fc0;

#[cfg(target_arch = "x86_64")]
const DENORMAL_ONE_BITS: u32 = 0x0000_0001;

#[cfg(target_arch = "x86_64")]
const DENORMAL_TWO_BITS: u32 = 0x0000_0002;

#[cfg(target_arch = "x86_64")]
#[repr(align(16))]
struct MxcsrSlot(u32);

/// 检查运行环境是否同时支持 AVX 指令与操作系统保存的 XMM/YMM 状态。
#[cfg(target_arch = "x86_64")]
#[poly]
fn avx_available() -> bool {
    // SAFETY: CPUID 指令在所有 x86_64 处理器上可用且不访问内存；`__cpuid` 在
    // MSRV 1.92 中仍为 unsafe，新工具链中已改为安全函数，保留 unsafe 块并允许
    // 其在新工具链下未使用。
    #[allow(unused_unsafe)]
    let leaf = unsafe { core::arch::x86_64::__cpuid(1) };
    let required = (1u32 << 27) | (1u32 << 28);
    if leaf.ecx & required != required {
        return false;
    }

    // SAFETY: 已确认 CPUID 报告 OSXSAVE 置位，XGETBV 可用；ECX=0 仅读取 XCR0。
    let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
    xcr0 & 0b110 == 0b110
}

/// 执行 `vaddss xmm3(7.0), xmm1(1.0), xmm2(2.0)` 并返回目标寄存器低 32 位。
#[cfg(target_arch = "x86_64")]
#[poly]
fn run_vex_vaddss() -> u32 {
    let result: u32;
    // SAFETY: 调用前已由 `avx_available` 确认 OSXSAVE/AVX 与 XCR0.SSE/AVX 均可用；
    // 仅执行寄存器间 VEX 指令，不访问内存，并声明了全部被修改的 XMM 寄存器。
    unsafe {
        core::arch::asm!(
            "vmovd xmm3, {seven:e}",
            "vmovd xmm1, {one:e}",
            "vmovd xmm2, {two:e}",
            "vaddss xmm3, xmm1, xmm2",
            "vmovd {out:e}, xmm3",
            seven = in(reg) SEVEN_F32_BITS,
            one = in(reg) ONE_F32_BITS,
            two = in(reg) TWO_F32_BITS,
            out = out(reg) result,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            options(nostack, nomem, preserves_flags),
        );
    }
    result
}

/// 在 MXCSR.DAZ=1 下执行 `vminss`（输入 `0x00000001` 与 `0x00000002`）并恢复 MXCSR。
#[cfg(target_arch = "x86_64")]
#[poly]
fn run_vminss_daz() -> u32 {
    let mut saved = MxcsrSlot(0);
    let daz = MxcsrSlot(MXCSR_MASK_ALL_DAZ);
    let result: u32;
    let saved_ptr = core::ptr::addr_of_mut!(saved.0);
    let daz_ptr = core::ptr::addr_of!(daz.0);
    // SAFETY: 调用前已由 `avx_available` 确认 OSXSAVE/AVX 与 XCR0.SSE/AVX 均可用；
    // `saved`/`daz` 为 16 字节对齐的有效栈槽，先保存 MXCSR、设置异常屏蔽与 DAZ，
    // 执行寄存器间 VEX 指令后在返回前恢复 MXCSR，并声明了全部被修改的 XMM 寄存器。
    unsafe {
        core::arch::asm!(
            "stmxcsr [{saved}]",
            "ldmxcsr [{daz}]",
            "vmovd xmm1, {one:e}",
            "vmovd xmm2, {two:e}",
            "vminss xmm0, xmm1, xmm2",
            "vmovd {out:e}, xmm0",
            "ldmxcsr [{saved}]",
            saved = in(reg) saved_ptr,
            daz = in(reg) daz_ptr,
            one = in(reg) DENORMAL_ONE_BITS,
            two = in(reg) DENORMAL_TWO_BITS,
            out = out(reg) result,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            options(nostack, preserves_flags),
        );
    }
    result
}

/// 判断 VEX 三操作数加法结果是否符合 `1.0 + 2.0 = 3.0`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn vex_addss_is_correct(result: u32) -> bool {
    result == VEX_ADDSS_EXPECTED
}

/// 判断 DAZ 置位时的 `VMINSS` 结果是否为 `+0.0`。
#[cfg(target_arch = "x86_64")]
#[poly]
fn vminss_daz_is_correct(result: u32) -> bool {
    result == 0
}

/// 检查 VEX 三操作数标量 SSE 指令是否遵循正确源操作数语义。
///
/// 预置目标寄存器 `xmm3=7.0`、源操作数 `xmm1=1.0` 与 `xmm2=2.0`，执行
/// `vaddss xmm3, xmm1, xmm2` 并检查结果是否为 `3.0`（`0x40400000`）。
/// 令牌校验为 `true` 表示语义正确；`false` 表示命中已知模拟器异常。
///
/// 仅 x86_64 支持；运行时先检查 CPUID leaf 1 的 OSXSAVE/AVX 位与
/// `XGETBV(0)` 的 XCR0.SSE/AVX 位，任一不满足时返回 `None`。
#[poly]
pub fn vex_three_operand() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        if !avx_available() {
            return None;
        }
        Some(crate::step_token(vex_addss_is_correct(run_vex_vaddss())))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// 检查 `VMINSS` 在 MXCSR.DAZ 置位时是否正确处理 denormal 输入。
///
/// 保存调用方 MXCSR，设置异常屏蔽与 DAZ（`0x1fc0`），以 `0x00000001` 与
/// `0x00000002` 两个 denormal 执行 `vminss`，随后恢复原 MXCSR；结果应为
/// `+0.0`（`0x00000000`）。令牌校验为 `true` 表示语义正确；`false` 表示
/// 命中已知模拟器异常。
///
/// 仅 x86_64 支持；运行时先检查 CPUID leaf 1 的 OSXSAVE/AVX 位与
/// `XGETBV(0)` 的 XCR0.SSE/AVX 位，任一不满足时返回 `None`。
#[poly]
pub fn vminss_daz() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        if !avx_available() {
            return None;
        }
        Some(crate::step_token(vminss_daz_is_correct(run_vminss_daz())))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[cfg(target_arch = "x86_64")]
    #[poly]
    fn read_mxcsr() -> u32 {
        let mut slot = MxcsrSlot(0);
        let ptr = core::ptr::addr_of_mut!(slot.0);
        // SAFETY: `slot` 为 16 字节对齐的有效 32 位栈槽，STMXCSR 只写入该槽。
        unsafe {
            core::arch::asm!(
                "stmxcsr [{ptr}]",
                ptr = in(reg) ptr,
                options(nostack, preserves_flags),
            );
        }
        slot.0
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn pure_verdict_helpers_reject_known_emulator_results() {
        assert!(vex_addss_is_correct(0x4040_0000));
        assert!(!vex_addss_is_correct(0x4110_0000));
        assert!(vminss_daz_is_correct(0));
        assert!(!vminss_daz_is_correct(0x0000_0002));
    }

    #[test]
    fn probes_respect_avx_gate_and_return_verifiable_tokens() {
        #[cfg(target_arch = "x86_64")]
        let supported = avx_available();
        #[cfg(not(target_arch = "x86_64"))]
        let supported = false;

        let vex = vex_three_operand();
        let vmin = vminss_daz();
        if supported {
            let vex = vex.expect("AVX-capable x86_64 must run VEX probe");
            let vmin = vmin.expect("AVX-capable x86_64 must run VMINSS probe");
            assert!(verify(vex).is_ok());
            assert!(verify(vmin).is_ok());
        } else {
            assert!(vex.is_none());
            assert!(vmin.is_none());
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "requires a native, AVX-capable x86_64 host (not QEMU/Unicorn)"]
    fn native_probes_pass_on_compliant_host() {
        if !avx_available() {
            return;
        }
        let vex = vex_three_operand().expect("AVX probe token");
        let vmin = vminss_daz().expect("VMINSS probe token");
        assert!(verify(vex).expect("VEX token must verify").0);
        assert!(verify(vmin).expect("VMINSS token must verify").0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn vminss_daz_restores_mxcsr() {
        if !avx_available() {
            return;
        }
        let before = read_mxcsr();
        let _ = vminss_daz();
        let after = read_mxcsr();
        assert_eq!(before, after);
    }
}
