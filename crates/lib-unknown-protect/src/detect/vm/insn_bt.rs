//! x86_64 BT 家族未定义标志行为指纹探针。

use lib_unknown_polymorphism::poly;

/// `LAHF` 结果中用于行为指纹的 `SF/ZF/AF/PF/CF` 位掩码。
///
/// `LAHF` 将 `SF:ZF:0:AF:0:PF:1:CF` 写入 `AH`，此处只保留需要比较的
/// `SF`、`ZF`、`AF`、`PF` 与 `CF` 位；其中 `SF`、`AF`、`PF` 在 `BT` 后为
/// Intel SDM 未定义位（`CF` 由所选位定义，`ZF` 不受影响）。
#[cfg(target_arch = "x86_64")]
const LAHF_FINGERPRINT_MASK: u32 = 0x00d5;

/// 原生实现执行 `add eax, 1`（`eax = 0x0f`）后紧接 `bt r8d, r9d` 的参考指纹。
///
/// `ADD` 得到 `0x10`：`AF = 1`，`OF/PF/SF/ZF/CF = 0`。`BT` 仅定义
/// `CF = 所选位` 且不影响 `ZF`，其余 `OF/SF/AF/PF` 为 undefined；原生
/// x86_64 实现恰好保留 `ADD` 建立的这些未定义位，因此以该组合作为行为指纹。
#[cfg(target_arch = "x86_64")]
const EXPECTED_FINGERPRINT_FLAGS: u32 = 0x0010;

/// 判断 `LAHF` 与 `SETO` 读出的标志是否命中原生实现的行为指纹。
#[cfg(target_arch = "x86_64")]
#[poly]
fn matches_native_fingerprint(lahf: u32, overflow: u32) -> bool {
    let observed = (lahf & LAHF_FINGERPRINT_MASK) | ((overflow & 1) << 11);
    observed == EXPECTED_FINGERPRINT_FLAGS
}

/// 在 `add eax, 1` 后执行 `bt r8d, r9d`（所选位为 0），返回 `(LAHF, OF)`。
///
/// 读取必须紧接在 `BT` 之后，避免任何中间指令触发懒标志物化；
/// 使用 `LAHF` + `SETO` 读取标志，不依赖栈或内存。
#[cfg(target_arch = "x86_64")]
#[poly]
fn read_flags_after_add_bt() -> (u32, u32) {
    let lahf: u64;
    let overflow: u64;
    // SAFETY: 序列仅使用寄存器操作数与用户态指令 `mov`/`xor`/`add`/`bt`/
    // `lahf`/`seto`/`movzx`，不读写内存、不触碰栈或段寄存器、不会触发异常；
    // `rax`/`rdx` 通过输出约束返回，`r8`/`r9` 声明为被改写输出，条件码按
    // Rust 内联汇编默认规则视为被改写（未设置 `preserves_flags`），由编译器
    // 处理调用方活跃值的保存与恢复。
    unsafe {
        core::arch::asm!(
            "mov eax, 0x0000000f",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "add eax, 1",
            "bt r8d, r9d",
            "lahf",
            "seto dl",
            "movzx eax, ah",
            "movzx edx, dl",
            out("rax") lahf,
            out("rdx") overflow,
            out("r8") _,
            out("r9") _,
            options(nostack, nomem),
        );
    }
    (lahf as u32, overflow as u32)
}

/// 在 `add eax, 1` 后执行 `bt r8d, r9d`（所选位为 1），返回 `(LAHF, OF)`。
///
/// 读取必须紧接在 `BT` 之后，避免任何中间指令触发懒标志物化；
/// 使用 `LAHF` + `SETO` 读取标志，不依赖栈或内存。
#[cfg(all(test, target_arch = "x86_64"))]
#[poly]
fn read_flags_after_add_bt_set_bit() -> (u32, u32) {
    let lahf: u64;
    let overflow: u64;
    // SAFETY: 序列仅使用寄存器操作数与用户态指令 `mov`/`xor`/`add`/`bt`/
    // `lahf`/`seto`/`movzx`，不读写内存、不触碰栈或段寄存器、不会触发异常；
    // `rax`/`rdx` 通过输出约束返回，`r8`/`r9` 声明为被改写输出，条件码按
    // Rust 内联汇编默认规则视为被改写（未设置 `preserves_flags`），由编译器
    // 处理调用方活跃值的保存与恢复。
    unsafe {
        core::arch::asm!(
            "mov eax, 0x0000000f",
            "mov r8d, 1",
            "xor r9d, r9d",
            "add eax, 1",
            "bt r8d, r9d",
            "lahf",
            "seto dl",
            "movzx eax, ah",
            "movzx edx, dl",
            out("rax") lahf,
            out("rdx") overflow,
            out("r8") _,
            out("r9") _,
            options(nostack, nomem),
        );
    }
    (lahf as u32, overflow as u32)
}

/// 执行 `LAHF` 前检查 CPUID 是否声明 64 位 `LAHF/SAHF` 支持（LAHF_LM）。
#[cfg(target_arch = "x86_64")]
#[poly]
fn lahf_lm_supported() -> bool {
    use core::arch::x86_64::__cpuid;
    // SAFETY: CPUID 不访问内存且不修改架构状态；先检查最大扩展叶，避免读取不支持的叶。
    #[allow(unused_unsafe)]
    let max_extended = unsafe { __cpuid(0x8000_0000) }.eax;
    if max_extended < 0x8000_0001 {
        return false;
    }
    // SAFETY: 同上。
    #[allow(unused_unsafe)]
    let features = unsafe { __cpuid(0x8000_0001) }.ecx;
    features & 1 != 0
}

/// 检查 `BT` 未定义标志行为指纹。
///
/// Intel SDM 中 `BT` 仅定义 `CF = 所选位` 且不影响 `ZF`，`OF/SF/AF/PF` 均为
/// undefined。执行 `eax = 0x0f`、`add eax, 1` 后紧跟 `bt r8d, r9d`
/// （`r8d = r9d = 0`），再读取并比较 `SF/ZF/AF/PF/CF` 与 `OF`：原生实现
/// 恰好保留 `ADD` 建立的 `OF/SF/AF/PF`，本探针以此行为指纹判定，令牌为
/// `true` 表示命中原生行为指纹，`false` 表示 `BT` 改写了这些未定义位（例如
/// QEMU 丢弃 `AF` 会命中 `false`）。任何合法改写未定义位的模拟器或异构 CPU
/// 都可能命中 `false`，存在误报边界。非 x86_64 平台返回 `None`；x86_64 上
/// 入口先检查 `CPUID.80000001H:ECX[0]`（LAHF_LM），未声明 64 位 `LAHF/SAHF`
/// 时返回 `None`。
#[poly]
pub fn bt_flags() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        if !lahf_lm_supported() {
            return None;
        }
        let (lahf, overflow) = read_flags_after_add_bt();
        Some(crate::step_token(matches_native_fingerprint(
            lahf, overflow,
        )))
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

    #[test]
    fn classifier_requires_native_fingerprint() {
        assert!(matches_native_fingerprint(0x12, 0));
        assert!(!matches_native_fingerprint(0x02, 0));
        assert!(!matches_native_fingerprint(0x12, 1));
        assert!(!matches_native_fingerprint(0x12 ^ 0x01, 0));
        assert!(!matches_native_fingerprint(0x12 ^ 0x04, 0));
        assert!(!matches_native_fingerprint(0x12 ^ 0x40, 0));
        assert!(!matches_native_fingerprint(0x12 ^ 0x80, 0));
    }

    #[test]
    fn classifier_ignores_non_flag_bits() {
        assert!(matches_native_fingerprint(0x12 | 0x20 | 0x08, 0));
    }

    #[test]
    fn classifier_maps_to_verifiable_token() {
        assert!(
            verify(crate::step_token(matches_native_fingerprint(0x12, 0)))
                .unwrap()
                .0
        );
        assert!(
            !verify(crate::step_token(matches_native_fingerprint(0x02, 0)))
                .unwrap()
                .0
        );
    }

    #[test]
    fn bt_sets_cf_for_selected_set_bit() {
        let (lahf, _) = read_flags_after_add_bt_set_bit();
        assert_eq!(lahf & 0x01, 0x01, "BT 应将 CF 置为所选位 1");
    }

    #[test]
    fn probe_returns_verifiable_token() {
        let token = bt_flags().expect("BT probe should return a token on x86_64");
        assert!(verify(token).is_ok());
    }
}

#[cfg(all(test, not(target_arch = "x86_64")))]
mod tests_non_x86_64 {
    use super::*;

    #[test]
    fn probe_returns_none_off_x86_64() {
        assert!(bt_flags().is_none());
    }
}
