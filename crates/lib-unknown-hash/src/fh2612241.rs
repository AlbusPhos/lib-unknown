// SPDX-License-Identifier: MPL-2.0
//! 128 位轻量模糊哈希 `fh2612241`。
//!
//! 将输入按 4 字节滑窗映射到 16 个桶，再按各桶计数相对均值的归一化偏差量化为
//! 16 个字节并组成 `u128`。输入长度小于 32 字节时无法计算。该算法用于相似性比较，
//! 不是密码学哈希；作为非标准自研实现，其输出与参数不承诺跨版本稳定。

use lib_unknown_polymorphism::poly;

/// 最小有效输入长度（字节），保证滑窗统计具有足够样本。
const MIN_LEN: usize = 32;
/// 桶数量；每个桶占 `u128` 中的 1 字节。
const BUCKETS: usize = 16;

/// 将 4 字节窗口映射到 `0..BUCKETS` 的桶下标。
#[poly(inline = 0.9)]
fn bucket_from_u32(w: u32) -> usize {
    let v1 = w.wrapping_mul(0x7feb_352d);
    let v2 = ((w & 0x00ff_ff00) | (w >> 24) | (w << 24)).wrapping_mul(0x846c_a68b);
    (((v1 ^ v2) >> 25) & 0x0f) as usize
}

/// 以 8 字节读取一次处理 4 个重叠窗口的快速桶计数。
#[poly(inline = 0.6)]
fn count_buckets_fast(data: &[u8]) -> [u32; BUCKETS] {
    let mut b0 = [0_u32; BUCKETS];
    let mut b1 = [0_u32; BUCKETS];
    let mut b2 = [0_u32; BUCKETS];
    let mut b3 = [0_u32; BUCKETS];

    let mut i = 0;
    let limit = data.len() - 7;
    while i < limit {
        let q = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        b0[bucket_from_u32(q as u32)] += 1;
        b1[bucket_from_u32((q >> 8) as u32)] += 1;
        b2[bucket_from_u32((q >> 16) as u32)] += 1;
        b3[bucket_from_u32((q >> 24) as u32)] += 1;
        i += 4;
    }

    for window in data[i..].windows(4) {
        let w = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        b0[bucket_from_u32(w)] += 1;
    }

    let mut counts = [0_u32; BUCKETS];
    for j in 0..BUCKETS {
        counts[j] = b0[j] + b1[j] + b2[j] + b3[j];
    }
    counts
}

/// 超长输入下逐窗口饱和累计的桶计数。
#[poly(inline = 0.25, cold = 0.9)]
fn count_buckets_saturating(data: &[u8]) -> [u32; BUCKETS] {
    let mut counts = [0_u32; BUCKETS];
    for window in data.windows(4) {
        let w = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        let bucket = bucket_from_u32(w);
        counts[bucket] = counts[bucket].saturating_add(1);
    }
    counts
}

/// 计算桶计数总和以及各桶 `16 * count - sum` 的绝对偏差之和。
#[poly(inline = 0.9)]
fn calc_sum_and_mad_scaled(counts: &[u32; BUCKETS]) -> (u64, u64) {
    let mut sum = 0_u64;
    for &c in counts {
        sum += u64::from(c);
    }
    let mut mad_scaled = 0_u64;
    for &c in counts {
        mad_scaled += (u64::from(c) << 4).abs_diff(sum);
    }
    (sum, mad_scaled)
}

/// 在 `mad_scaled != 0` 时按归一化偏差量化单个桶计数到 `0..=255`。
#[poly(inline = 0.85)]
fn quantize_mad_nonzero(count: u32, sum: u64, mad_scaled: u64) -> u8 {
    let diff = (i64::from(count) << 4) - (sum as i64);
    let numerator = diff * 512;
    let denominator = mad_scaled as i64;
    let half = denominator >> 1;
    let z = if numerator >= 0 {
        (numerator + half) / denominator
    } else {
        (numerator - half) / denominator
    };
    (128 + z).clamp(0, 255) as u8
}

/// 计算输入的 128 位轻量模糊哈希。
///
/// 输入长度小于 32 字节时返回 `None`；成功时返回 16 个量化桶组成的摘要，
/// 每个桶占 1 字节，`u128` 使用小端字节布局（桶 0 位于最低有效字节）。
/// 量化值范围为 `0..=255`，离群桶的偏差会被截断到边界。该哈希用于相似性比较，
/// 不是密码学哈希，且输出不承诺跨版本稳定。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_hash::fh2612241::fh2612241_calc;
///
/// let data = [0_u8; 32];
/// assert!(fh2612241_calc(&data).is_some());
/// assert!(fh2612241_calc(&data[..31]).is_none());
/// ```
#[poly]
pub fn fh2612241_calc(data: &[u8]) -> Option<u128> {
    if data.len() < MIN_LEN {
        return None;
    }

    let counts = if data.len() <= (u32::MAX as usize).saturating_add(3) {
        count_buckets_fast(data)
    } else {
        count_buckets_saturating(data)
    };

    let (sum, mad_scaled) = calc_sum_and_mad_scaled(&counts);
    if mad_scaled == 0 {
        return Some(u128::from_le_bytes([128; BUCKETS]));
    }

    let mut out = [0_u8; BUCKETS];
    for (dst, &count) in out.iter_mut().zip(&counts) {
        *dst = quantize_mad_nonzero(count, sum, mad_scaled);
    }
    Some(u128::from_le_bytes(out))
}

/// 计算两个 `fh2612241` 摘要之间的差异度。
///
/// 返回 16 个桶字节绝对差之和除以 16 后的向上取整值，范围为 `0..=255`；
/// 相同摘要返回 `0`，数值越大表示差异越大。差异度随摘要布局和算法版本确定，
/// 不承诺跨版本稳定。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_hash::fh2612241::{fh2612241_calc, fh2612241_diff};
///
/// let h1 = fh2612241_calc(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
/// let h2 = fh2612241_calc(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0").unwrap();
/// assert_eq!(fh2612241_diff(h1, h1), 0);
/// dbg!(fh2612241_diff(h1, h2));
/// ```
#[poly]
pub fn fh2612241_diff(h1: u128, h2: u128) -> u8 {
    let b1 = h1.to_le_bytes();
    let b2 = h2.to_le_bytes();
    let mut sum = 0_u32;
    for i in 0..BUCKETS {
        sum += u32::from(b1[i].abs_diff(b2[i]));
    }
    ((sum + 15) >> 4) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_sample(buf: &mut [u8]) {
        let mut state = 0x1234_5678_9abc_def0_u64;
        for byte in buf {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 56) as u8;
        }
    }

    #[test]
    fn calc_rejects_short_inputs() {
        let data = [0_u8; MIN_LEN];
        for len in 0..MIN_LEN {
            assert!(fh2612241_calc(&data[..len]).is_none(), "len = {len}");
        }
        assert!(fh2612241_calc(&data).is_some());
    }

    #[test]
    fn bucket_count_paths_agree() {
        let mut buf = [0_u8; 4096];
        fill_sample(&mut buf);
        for len in [32, 33, 35, 36, 63, 64, 257, 1024, 4096] {
            let data = &buf[..len];
            let fast = count_buckets_fast(data);
            let saturating = count_buckets_saturating(data);
            assert_eq!(fast, saturating, "len = {len}");
            let total: u32 = fast.iter().copied().sum();
            assert_eq!(total as usize, len - 3, "len = {len}");
        }
    }

    #[test]
    fn quantization_helpers() {
        assert_eq!(calc_sum_and_mad_scaled(&[5; BUCKETS]), (80, 0));

        let mut counts = [1_u32; BUCKETS];
        counts[0] = 2;
        let (sum, mad_scaled) = calc_sum_and_mad_scaled(&counts);
        assert_eq!((sum, mad_scaled), (17, 30));
        assert_eq!(quantize_mad_nonzero(2, sum, mad_scaled), 255);
        assert_eq!(quantize_mad_nonzero(1, sum, mad_scaled), 111);
    }

    #[test]
    fn calc_matches_golden_vectors() {
        let zero = fh2612241_calc(&[0_u8; MIN_LEN]).unwrap();
        let mut expected_zero = [111_u8; BUCKETS];
        expected_zero[0] = 255;
        assert_eq!(zero.to_le_bytes(), expected_zero);

        let mut data = [0_u8; 64];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
        let h = fh2612241_calc(&data).unwrap();
        assert_eq!(h, fh2612241_calc(&data).unwrap());
        assert_eq!(
            h.to_le_bytes(),
            [
                102, 102, 102, 102, 102, 102, 129, 150, 109, 199, 255, 109, 102, 102, 122, 150
            ]
        );
    }

    #[test]
    fn diff_rounds_up_and_is_bounded() {
        let mut bytes = [0_u8; BUCKETS];
        bytes[0] = 1;
        let h1 = u128::from_le_bytes(bytes);
        assert_eq!(fh2612241_diff(0, h1), 1);
        assert_eq!(fh2612241_diff(h1, 0), 1);

        bytes[0] = 16;
        let h16 = u128::from_le_bytes(bytes);
        assert_eq!(fh2612241_diff(0, h16), 1);

        bytes[0] = 17;
        let h17 = u128::from_le_bytes(bytes);
        assert_eq!(fh2612241_diff(0, h17), 2);

        assert_eq!(fh2612241_diff(0, u128::MAX), 255);
    }

    #[test]
    fn test_demo() {
        let h1 =
            fh2612241_calc(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        let h2 =
            fh2612241_calc(b"789abcdef0123456789a789abcdef0123456789a789abcdef0123456789a789a")
                .unwrap();
        assert_eq!(fh2612241_diff(h1, h1), 0);
        dbg!((h1, h2));
        dbg!(fh2612241_diff(h1, h2));

        let h3 = fh2612241_calc(
            b"000000000000000000000000000000220000031000000000000003600000000000000070000000000000000000000000000000000000000220000031000000000000003600000000000000070000000000",
        )
        .unwrap();
        let h4 = fh2612241_calc(
            b"441144444444wdrff4g5g5taqqq   4445444444444444wdrff4g5g5taqqq   444544wdrff4g5g5taqqq   444544444444wdrff4g5g5taqqq   44454444444333344444wdrff4g5g5taqqq   44454333334444444wdrff4g5g5taqqq   44454444444wdrff4g5g5taqqq   4445444444474444444444444444444444470",
        )
        .unwrap();
        dbg!((h3, h4));
        dbg!(fh2612241_diff(h3, h4));
    }
}
