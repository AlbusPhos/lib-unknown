// SPDX-License-Identifier: MPL-2.0

//! 不透明谓词核心算法层（按耗时分为 `fast`、`medium`、`heavy` 三级）。

/// 低延迟不透明谓词（~10–120 ns）：适合高频热路径与循环内部。
pub mod fast;
/// 高复杂度不透明谓词（~1.2–4.5 µs）：适合初始化、鉴权与解密入口等关键校验点。
pub mod heavy;
/// 中等复杂度不透明谓词（~60–1000 ns）：适合常规业务逻辑分支。
pub mod medium;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::utils::mask_and_verify::verify;
    use core::mem::size_of;
    use core::slice;
    use lib_unknown_rand::core::fill_bytes;
    use std::println;
    use std::time::Instant;
    use std::vec;

    type PredicateEntry = (fn(u64, bool) -> u64, &'static str, bool);
    static ALL: &[PredicateEntry] = &[
        (fast::f_fib_gcd_identity, "f_fib_gcd_identity", true),
        (fast::f_pell_equation, "f_pell_equation", true),
        (fast::t_mba_identity, "t_mba_identity", false),
        (fast::t_odd_square_mod8, "t_odd_square_mod8", false),
        (medium::f_collatz_convergence, "f_collatz_convergence", true),
        (medium::f_two_squares_4k3, "f_two_squares_4k3", true),
        (medium::t_kaprekar_6174, "t_kaprekar_6174", false),
        (
            medium::t_lagrange_four_squares,
            "t_lagrange_four_squares",
            false,
        ),
        (heavy::f_goldbach_even_split, "f_goldbach_even_split", true),
        (
            heavy::t_adjacent_cubic_primes,
            "t_adjacent_cubic_primes",
            false,
        ),
    ];

    #[test]
    fn test_heavy_predicates() {
        let n = 4096usize;
        let mut x = vec![0u64; n];

        // SAFETY: `x` 为长度 `n` 的已初始化 `Vec<u64>`，对齐且无填充字节，`u64` 到 `u8` 切片转换满足总字节数一致。
        unsafe {
            let bytes =
                slice::from_raw_parts_mut(x.as_mut_ptr().cast::<u8>(), x.len() * size_of::<u64>());
            fill_bytes(bytes);
        }

        for (f, s, not) in ALL {
            // x = 0 会命中 f_goldbach_even_split 的 even == 4 边界分支
            for &edge in &[0u64, 1, 2, u64::MAX] {
                assert!(verify(f(edge, *not)).unwrap().0);
                assert!(!verify(f(edge, !*not)).unwrap().0);
            }

            let i = Instant::now();
            for &val in &x {
                assert!(verify(f(val, *not)).unwrap().0);
            }
            println!("{s:<30}  {} ns", i.elapsed().as_nanos() / n as u128);
        }
    }
}
