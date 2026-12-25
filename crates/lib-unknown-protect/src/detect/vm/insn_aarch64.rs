//! AArch64 指令语义探针。

use lib_unknown_polymorphism::poly;

/// 仅在 AArch64 小端 Linux / Android 上启用真实探针。
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
mod target {
    pub(super) const HWCAP_ATOMICS: u64 = 1 << 8;
}

/// 纯判定辅助：auxv 解析与结果比对（在 `test` 下也编入，便于非 AArch64 主机单测）。
#[cfg(any(
    all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ),
    test
))]
mod support {
    use lib_unknown_polymorphism::poly;

    /// `AT_NULL`：auxv 结束标记。
    const AT_NULL: u64 = 0;
    /// `AT_HWCAP`：CPU 特性位图键。
    const AT_HWCAP: u64 = 16;

    /// 每条 LSE 用例的期望 `(新内存值, 返回的旧值)`。
    ///
    /// 顺序：LDSMAXAB、LDSMINAB、LDSMAXAH、LDSMAXAL W、LDSMAXAL X。
    const EXPECTED: [(u64, u64); 5] = [
        (0x00, 0x00),
        (0xF8, 0xF8),
        (0x0F03, 0xF088),
        (0x0000_007B, 0x7B),
        (0x0, 0x0),
    ];

    /// 从 auxv 字节流中保守解析 `AT_HWCAP`。
    ///
    /// 仅接受完整的 16 字节 `(u64, u64)` 小端表项；遇到 `AT_NULL` 立即停止，
    /// 尾部不足 16 字节的残余数据忽略。未找到 `AT_HWCAP` 时返回 `None`。
    #[poly]
    pub(super) fn parse_auxv_hwcap(auxv: &[u8]) -> Option<u64> {
        let (entries, _) = auxv.as_chunks::<16>();
        for entry in entries {
            let tag = u64::from_le_bytes(entry[..8].try_into().ok()?);
            let value = u64::from_le_bytes(entry[8..16].try_into().ok()?);
            if tag == AT_NULL {
                return None;
            }
            if tag == AT_HWCAP {
                return Some(value);
            }
        }
        None
    }

    /// 判断 5 条 LSE 观测结果是否全部符合有符号比较语义。
    #[poly]
    pub(super) fn results_match(observed: &[(u64, u64); 5]) -> bool {
        observed
            .iter()
            .zip(EXPECTED.iter())
            .all(|(got, want)| got == want)
    }
}

/// AArch64 LSE 探针实现。
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
mod probe {
    use lib_unknown_polymorphism::poly;

    use super::support::{parse_auxv_hwcap, results_match};
    use super::target::HWCAP_ATOMICS;

    /// 读取 `/proc/self/auxv` 并返回 `AT_HWCAP`。
    #[poly]
    fn read_hwcap() -> Option<u64> {
        const AUXV_LIMIT: usize = 4096;
        let mut buffer = [0u8; AUXV_LIMIT];
        let len = lib_unknown_sys::fs::read_into(c"/proc/self/auxv", &mut buffer).ok()?;
        if len == 0 || len == AUXV_LIMIT {
            return None;
        }
        parse_auxv_hwcap(&buffer[..len])
    }

    /// 当前进程运行环境是否声明支持 LSE 原子指令（`HWCAP_ATOMICS`）。
    ///
    /// 读取 `/proc/self/auxv` 失败、缺少 `AT_HWCAP` 或未置位 `HWCAP_ATOMICS`
    /// 均返回 `false`。
    #[poly]
    pub(super) fn supported() -> bool {
        matches!(read_hwcap(), Some(hwcap) if (hwcap & HWCAP_ATOMICS) != 0)
    }

    /// 顺序执行 5 条 LSE 编码，返回每条 `(新内存值, 返回的旧值)`。
    ///
    /// 调用前必须已确认 `supported()`；每条指令都使用栈上对齐的 `u64`
    /// 作为内存目标，寄存器布局与复现用例一致：源在 `x0`，地址在 `x1`，
    /// 旧值返回到 `x2`。
    #[poly]
    fn run_cases() -> [(u64, u64); 5] {
        let mut mem0: u64 = 0x00;
        let mut mem1: u64 = 0xF8;
        let mut mem2: u64 = 0xF088;
        let mut mem3: u64 = 0x7B;
        let mut mem4: u64 = 0x0;

        let src0: u64 = 0xB4;
        let src1: u64 = 0x00;
        let src2: u64 = 0x0F03;
        let src3: u64 = 0xD2A9_A464;
        let src4: u64 = 0xFFFF_FFFF_FFFF_FFB4;

        let addr0 = core::ptr::addr_of_mut!(mem0);
        let addr1 = core::ptr::addr_of_mut!(mem1);
        let addr2 = core::ptr::addr_of_mut!(mem2);
        let addr3 = core::ptr::addr_of_mut!(mem3);
        let addr4 = core::ptr::addr_of_mut!(mem4);

        let old0: u64;
        // SAFETY: 调用方已通过 `/proc/self/auxv` 的 `HWCAP_ATOMICS` 门控保证
        // LSE 指令可用；`.inst 0x38a04022` 为 `ldsmaxab w0, w2, [x1]`，
        // `x1` 指向 8 字节对齐的栈上可写 `u64`，1 字节访问有效且对齐；
        // `x0` 传入源值，`x2` 声明为输出接收旧值，未触碰其它寄存器或栈指针。
        unsafe {
            core::arch::asm!(
                ".inst 0x38a04022",
                in("x0") src0,
                in("x1") addr0,
                out("x2") old0,
            );
        }

        let old1: u64;
        // SAFETY: 同上，LSE 特性已门控；`.inst 0x38a05022` 为
        // `ldsminab w0, w2, [x1]`，访问 1 字节对齐栈内存；寄存器约束完整。
        unsafe {
            core::arch::asm!(
                ".inst 0x38a05022",
                in("x0") src1,
                in("x1") addr1,
                out("x2") old1,
            );
        }

        let old2: u64;
        // SAFETY: 同上，LSE 特性已门控；`.inst 0x78a04022` 为
        // `ldsmaxah w0, w2, [x1]`，访问 2 字节对齐栈内存；寄存器约束完整。
        unsafe {
            core::arch::asm!(
                ".inst 0x78a04022",
                in("x0") src2,
                in("x1") addr2,
                out("x2") old2,
            );
        }

        let old3: u64;
        // SAFETY: 同上，LSE 特性已门控；`.inst 0xb8e04022` 为
        // `ldsmaxal w0, w2, [x1]`，访问 4 字节对齐栈内存；寄存器约束完整。
        unsafe {
            core::arch::asm!(
                ".inst 0xb8e04022",
                in("x0") src3,
                in("x1") addr3,
                out("x2") old3,
            );
        }

        let old4: u64;
        // SAFETY: 同上，LSE 特性已门控；`.inst 0xf8e04022` 为
        // `ldsmaxal x0, x2, [x1]`（64 位对照），访问 8 字节对齐栈内存；
        // 寄存器约束完整。
        unsafe {
            core::arch::asm!(
                ".inst 0xf8e04022",
                in("x0") src4,
                in("x1") addr4,
                out("x2") old4,
            );
        }

        [
            (mem0, old0),
            (mem1, old1),
            (mem2, old2),
            (mem3, old3),
            (mem4, old4),
        ]
    }

    /// 执行 LSE 语义探针并返回是否全部符合有符号比较语义。
    #[poly]
    pub(super) fn semantics_ok() -> bool {
        results_match(&run_cases())
    }
}

/// 检查 AArch64 LSE 窄宽度有符号 min/max 的比较语义。
///
/// 仅在 AArch64 小端 Linux / Android 上运行真实探针；其它平台返回 `None`。
/// 执行前读取 `/proc/self/auxv`，解析 `AT_HWCAP` 并确认 `HWCAP_ATOMICS`
/// 置位（ARMv8.1 LSE 原子指令可用）；读取失败、未找到 `AT_HWCAP` 或未声明
/// LSE 特性时返回 `None`，不会在缺少特性的 CPU 上触发非法指令。
///
/// 返回 `Some(token)`：令牌校验为 `true` 表示 8/16/32 位有符号 LSE min/max
/// 指令（附 64 位对照）符合有符号比较语义；`false` 表示语义异常（例如某些
/// 模拟器错误地按无符号比较窄操作数）。`None` 表示平台或 CPU 特性不可判定，
/// 调用方不得将其视为检查通过。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn lse_signed_minmax() -> Option<u64> {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    let pass = probe::supported().then(probe::semantics_ok);
    #[cfg(not(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    )))]
    let pass: Option<bool> = None;
    pass.map(crate::step_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    )))]
    #[test]
    fn returns_none_on_unsupported_platforms() {
        assert!(lse_signed_minmax().is_none());
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    #[test]
    fn returns_token_only_when_lse_is_advertised() {
        if probe::supported() {
            let token = lse_signed_minmax().expect("HWCAP_ATOMICS 置位时应返回令牌");
            assert!(lib_unknown_opaque::verify(token).is_ok());
        } else {
            assert!(lse_signed_minmax().is_none());
        }
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    #[test]
    #[ignore = "requires a native AArch64 host with HWCAP_ATOMICS (not Unicorn)"]
    fn native_lse_probe_passes_on_compliant_host() {
        if !probe::supported() {
            return;
        }
        let token = lse_signed_minmax().expect("HWCAP_ATOMICS advertised");
        assert!(
            lib_unknown_opaque::verify(token)
                .expect("LSE token must verify")
                .0
        );
    }

    #[test]
    fn parse_auxv_finds_hwcap_after_earlier_entries() {
        let mut auxv = [0u8; 48];
        auxv[0..8].copy_from_slice(&6u64.to_le_bytes());
        auxv[8..16].copy_from_slice(&4096u64.to_le_bytes());
        auxv[16..24].copy_from_slice(&16u64.to_le_bytes());
        auxv[24..32].copy_from_slice(&(1u64 << 8).to_le_bytes());
        auxv[32..40].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(support::parse_auxv_hwcap(&auxv), Some(1 << 8));
    }

    #[test]
    fn parse_auxv_rejects_missing_terminated_or_truncated_hwcap() {
        let mut missing = [0u8; 32];
        missing[0..8].copy_from_slice(&6u64.to_le_bytes());
        missing[8..16].copy_from_slice(&4096u64.to_le_bytes());
        missing[16..24].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(support::parse_auxv_hwcap(&missing), None);

        let mut terminated_first = [0u8; 32];
        terminated_first[16..24].copy_from_slice(&16u64.to_le_bytes());
        terminated_first[24..32].copy_from_slice(&(1u64 << 8).to_le_bytes());
        assert_eq!(support::parse_auxv_hwcap(&terminated_first), None);

        let truncated = [16u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(support::parse_auxv_hwcap(&truncated), None);
    }

    const GOOD: [(u64, u64); 5] = [
        (0x00, 0x00),
        (0xF8, 0xF8),
        (0x0F03, 0xF088),
        (0x0000_007B, 0x7B),
        (0x0, 0x0),
    ];

    #[test]
    fn results_match_accepts_signed_semantics() {
        assert!(support::results_match(&GOOD));
    }

    #[test]
    fn results_match_rejects_unicorn_unsigned_semantics() {
        let unicorn = [
            (0xB4, 0x00),
            (0x00, 0xF8),
            (0xF088, 0xF088),
            (0xD2A9_A464, 0x7B),
            (0x0, 0x0),
        ];
        assert!(!support::results_match(&unicorn));
    }

    #[test]
    fn results_match_rejects_any_single_deviation() {
        for index in 0..GOOD.len() {
            let mut memory = GOOD;
            memory[index].0 ^= 1;
            assert!(!support::results_match(&memory));

            let mut returned = GOOD;
            returned[index].1 ^= 1;
            assert!(!support::results_match(&returned));
        }
    }
}
