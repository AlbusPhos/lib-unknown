// SPDX-License-Identifier: MPL-2.0
//! 六种 128 位轻量雪崩混合函数。
//!
//! 所有函数仅由可逆原语组合而成：右移异或、奇数乘法、循环移位、
//! `x + (x << k)`、常数加法以及二次置换 `x + (x * x | odd)`，
//! 因此每个函数都是 `u128` 上的双射；这里只提供正向混合，不暴露逆函数。

use lib_unknown_polymorphism::poly;

/// 由 SplitMix64 黄金比例常数扩展得到的奇数乘法常数。
const C1: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;
/// 由 SplitMix64 混洗常数扩展得到的奇数乘法常数。
const C2: u128 = 0xbf58_476d_1ce4_e5b9_94d0_49bb_1331_11eb;
/// 由 xxHash 质数扩展得到的奇数乘法常数。
const C3: u128 = 0xc2b2_ae3d_27d4_eb4f_1656_67b1_9ee4_9a45;
/// 由 Murmur/xxHash 混合常数扩展得到的奇数乘法常数。
const C4: u128 = 0x94d0_49bb_1331_11eb_85eb_ca6b_27d4_eb2f;

/// 乘-移雪崩混合：3 次右移异或穿插 2 次奇数乘法（SplitMix 风格）。
#[poly(inline = 0.6)]
pub const fn h1(mut x: u128) -> u128 {
    x ^= x >> 71;
    x = x.wrapping_mul(C1);
    x ^= x >> 59;
    x = x.wrapping_mul(C2);
    x ^= x >> 73;
    x
}

/// 旋转-加移-乘法雪崩混合：在乘法链中加入左移加与循环移位打散位序。
#[poly(inline = 0.6)]
pub const fn h2(mut x: u128) -> u128 {
    x ^= x >> 64;
    x = x.wrapping_mul(C1);
    x = x.rotate_left(31);
    x = x.wrapping_add(x << 17);
    x ^= x >> 57;
    x = x.wrapping_mul(C2);
    x ^= x >> 45;
    x
}

/// 二次非线性雪崩混合：`x + (x * x | 1)` 后再旋转、异或右移并乘法扩散。
#[poly(inline = 0.6)]
pub const fn h3(mut x: u128) -> u128 {
    x ^= x >> 63;
    x = x.wrapping_add(x.wrapping_mul(x) | 1);
    x = x.rotate_left(41);
    x ^= x >> 59;
    x = x.wrapping_mul(C1);
    x ^= x >> 67;
    x
}

/// 二次非线性加旋转雪崩混合：两次不同角度旋转夹住平方置换与乘法。
#[poly(inline = 0.6)]
pub const fn h4(mut x: u128) -> u128 {
    x ^= x >> 67;
    x = x.wrapping_add(x.wrapping_mul(x) | 5);
    x = x.rotate_left(37);
    x ^= x >> 53;
    x = x.wrapping_mul(C3);
    x = x.rotate_left(23);
    x ^= x >> 61;
    x
}

/// 常数加-乘法-加移雪崩混合：先注入常数，再经乘法与左移置换交叉扩散。
#[poly(inline = 0.6)]
pub const fn h5(mut x: u128) -> u128 {
    x = x.wrapping_add(0xd6e8_feb8_6659_fd93_a5a3_56c1_2b7e_151f);
    x ^= x >> 61;
    x = x.wrapping_mul(C2);
    x = x.rotate_left(43);
    x = x.wrapping_add(x << 17);
    x ^= x >> 67;
    x = x.wrapping_mul(C4);
    x ^= x >> 53;
    x
}

/// 二次置换加乘法链雪崩混合：以平方置换开头，经旋转、加移与两次乘法收尾。
#[poly(inline = 0.6)]
pub const fn h6(mut x: u128) -> u128 {
    x = x.wrapping_add(x.wrapping_mul(x) | 7);
    x ^= x >> 59;
    x = x.wrapping_mul(C4);
    x = x.rotate_left(61);
    x = x.wrapping_add(x << 23);
    x ^= x >> 47;
    x = x.wrapping_mul(C1);
    x ^= x >> 71;
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    type MixFn = fn(u128) -> u128;
    type MixCase = (&'static str, MixFn);

    const FUNCS: [MixCase; 6] = [
        ("h1", h1),
        ("h2", h2),
        ("h3", h3),
        ("h4", h4),
        ("h5", h5),
        ("h6", h6),
    ];

    /// 固定种子的 SplitMix64，仅用于测试取样，避免引入额外开发依赖。
    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u128(state: &mut u64) -> u128 {
        let lo = splitmix64(state) as u128;
        let hi = splitmix64(state) as u128;
        (hi << 64) | lo
    }

    fn boundary_input(idx: u32) -> Option<u128> {
        match idx {
            0 => Some(0),
            1 => Some(u128::MAX),
            2 => Some(1),
            3 => Some(1u128 << 127),
            4 => Some(0x5555_5555_5555_5555_5555_5555_5555_5555),
            5 => Some(0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa),
            6 => Some(0x0000_0000_0000_0000_ffff_ffff_ffff_ffff),
            7 => Some(0xffff_ffff_ffff_ffff_0000_0000_0000_0000),
            _ => None,
        }
    }

    /// 检查单比特翻转雪崩、SAC 矩阵、行列均值与汉明重量方差。
    fn check_avalanche(name: &str, func: fn(u128) -> u128) {
        const BITS: usize = 128;
        const SAMPLES: u32 = 4096;
        // B(128, 0.5) 下单次翻转翻转位数 <= 31 的概率约 3.1e-9。
        const MIN_ONES: u32 = 32;
        // 期望 2048，45.0% ~ 55.0%（约 ±6.4σ）。
        const ALLOWED_SAC_FLIPS: core::ops::RangeInclusive<u32> = 1843..=2253;

        let mut state = 0x1234_5678_9abc_def0u64;
        let mut flip_counts = [[0u32; BITS]; BITS];
        let mut in_bit_hamming = [0u64; BITS];
        let mut out_bit_hamming = [0u64; BITS];
        let mut total_hamming = 0u64;
        let mut total_hamming_sq = 0u64;

        for sample in 0..SAMPLES {
            let x = boundary_input(sample).unwrap_or_else(|| next_u128(&mut state));
            let y = func(x);

            for in_bit in 0..BITS {
                let diff = y ^ func(x ^ (1u128 << in_bit));
                let ones = diff.count_ones();
                assert!(
                    ones >= MIN_ONES,
                    "[{name}] 单次翻转雪崩不足: in_bit={in_bit}, x={x:#034x}, \
                     diff={diff:#034x}, 仅翻转 {ones}/{BITS} 位 (最低要求 {MIN_ONES})"
                );

                let ones_u64 = ones as u64;
                total_hamming += ones_u64;
                total_hamming_sq += ones_u64 * ones_u64;
                in_bit_hamming[in_bit] += ones_u64;

                let mut d = diff;
                while d != 0 {
                    let out_bit = d.trailing_zeros() as usize;
                    flip_counts[in_bit][out_bit] += 1;
                    out_bit_hamming[out_bit] += 1;
                    d &= d - 1;
                }
            }
        }

        for (in_bit, row) in flip_counts.iter().enumerate() {
            for (out_bit, &count) in row.iter().enumerate() {
                assert!(
                    ALLOWED_SAC_FLIPS.contains(&count),
                    "[{name}] SAC 矩阵单点异常 (in_bit={in_bit}, out_bit={out_bit}): \
                     翻转 {count}/{SAMPLES} 次, 允许区间 {ALLOWED_SAC_FLIPS:?}"
                );
            }
        }

        let bit_trials = (SAMPLES as u64) * (BITS as u64);
        let expected_bit_sum = bit_trials / 2;
        let max_bit_dev = bit_trials / 40;
        for b in 0..BITS {
            assert!(
                in_bit_hamming[b].abs_diff(expected_bit_sum) <= max_bit_dev,
                "[{name}] 输入位扩散均值偏离 (in_bit={b}): \
                 实际翻转 {}/{bit_trials}, 期望 {expected_bit_sum}, 最大允许偏差 ±{max_bit_dev}",
                in_bit_hamming[b]
            );
            assert!(
                out_bit_hamming[b].abs_diff(expected_bit_sum) <= max_bit_dev,
                "[{name}] 输出位响应均值偏离 (out_bit={b}): \
                 实际翻转 {}/{bit_trials}, 期望 {expected_bit_sum}, 最大允许偏差 ±{max_bit_dev}",
                out_bit_hamming[b]
            );
        }

        let total_trials = bit_trials * (BITS as u64);
        let expected_total = total_trials / 2;
        let max_global_dev = total_trials / 100;
        assert!(
            total_hamming.abs_diff(expected_total) <= max_global_dev,
            "[{name}] 全局雪崩均值偏离: 总翻转 {total_hamming}/{total_trials}, \
             期望 {expected_total}, 最大允许偏差 ±{max_global_dev}"
        );

        let n_flips = (SAMPLES as u64) * (BITS as u64);
        let avg = total_hamming as f64 / n_flips as f64;
        let variance = total_hamming_sq as f64 / n_flips as f64 - avg * avg;
        let expected_var = (BITS as f64) * 0.25;
        let var_tol = expected_var * 0.08;
        assert!(
            (variance - expected_var).abs() <= var_tol,
            "[{name}] 汉明重量分布方差异常: 实测 {variance:.3}, \
             理论 {expected_var:.3} (允许偏差 ±{var_tol:.3})"
        );
    }

    #[test]
    fn test_avalanche() {
        for (name, func) in FUNCS {
            check_avalanche(name, func);
        }
    }

    #[test]
    fn test_functions_are_distinct() {
        let mut state = 0x0fed_cba9_8765_4321u64;
        for _ in 0..64 {
            let x = next_u128(&mut state);
            let outputs = FUNCS.map(|(_, func)| func(x));
            for i in 0..outputs.len() {
                for j in (i + 1)..outputs.len() {
                    assert_ne!(
                        outputs[i],
                        outputs[j],
                        "h{} 与 h{} 在 x={x:#034x} 上输出相同",
                        i + 1,
                        j + 1
                    );
                }
            }
        }
    }
}
