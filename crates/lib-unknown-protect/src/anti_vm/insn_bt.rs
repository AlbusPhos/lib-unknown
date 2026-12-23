//! x86/x86_64 BT 家族标志保留探针。

use lib_unknown_polymorphism::poly;

/// `LAHF` 结果中 `SF/ZF/AF/PF/CF` 对应的已定义标志位掩码。
///
/// `LAHF` 将 `SF:ZF:0:AF:0:PF:1:CF` 写入 `AH`，此处只保留需要比较的
/// `SF`、`ZF`、`AF`、`PF` 与 `CF` 位。
#[cfg(target_arch = "x86_64")]
const LAHF_DEFINED_MASK: u32 = 0x00d5;

/// `add eax, 1`（`eax = 0x0f`）后紧接 `bt r8d, r9d` 的预期已定义标志。
///
/// `ADD` 得到 `0x10`：`AF = 1`，`OF/PF/SF/ZF/CF = 0`；`BT` 选取 `r8d`
/// 第 0 位（0），将 `CF` 置为 0 并保持其余已定义标志不变。
#[cfg(target_arch = "x86_64")]
const EXPECTED_DEFINED_FLAGS: u32 = 0x0010;

/// 判断 `LAHF` 与 `SETO` 读出的标志是否与预期一致。
#[cfg(target_arch = "x86_64")]
#[poly]
fn flags_preserved(lahf: u32, overflow: u32) -> bool {
    let defined = (lahf & LAHF_DEFINED_MASK) | ((overflow & 1) << 11);
    defined == EXPECTED_DEFINED_FLAGS
}

/// 在 `add eax, 1` 后执行 `bt r8d, r9d`，返回 `(LAHF, OF)`。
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

/// 检查 `BT` 指令是否保留前序 `ADD` 建立的定义明确标志（含 `AF` 与 `OF`）。
///
/// 执行 `eax = 0x0f`、`add eax, 1` 后紧跟 `bt r8d, r9d`（`r8d = r9d = 0`），
/// 再读取并比较 `SF/ZF/AF/PF/CF` 与 `OF`。校验令牌为 `true` 表示标志保持
/// 预期，`false` 表示命中 `BT` 改写标志的缺陷；非 x86_64 平台返回 `None`。
#[poly]
pub fn bt_flags() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let (lahf, overflow) = read_flags_after_add_bt();
        Some(crate::step_token(flags_preserved(lahf, overflow)))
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
    fn classifier_requires_preserved_defined_flags() {
        assert!(flags_preserved(0x12, 0));
        assert!(!flags_preserved(0x02, 0));
        assert!(!flags_preserved(0x12, 1));
        assert!(!flags_preserved(0x12 ^ 0x01, 0));
        assert!(!flags_preserved(0x12 ^ 0x04, 0));
        assert!(!flags_preserved(0x12 ^ 0x40, 0));
        assert!(!flags_preserved(0x12 ^ 0x80, 0));
    }

    #[test]
    fn classifier_ignores_non_flag_bits() {
        assert!(flags_preserved(0x12 | 0x20 | 0x08, 0));
    }

    #[test]
    fn classifier_maps_to_verifiable_token() {
        assert!(
            verify(crate::step_token(flags_preserved(0x12, 0)))
                .unwrap()
                .0
        );
        assert!(
            !verify(crate::step_token(flags_preserved(0x02, 0)))
                .unwrap()
                .0
        );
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
