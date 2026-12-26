// SPDX-License-Identifier: MPL-2.0
//! 128 位轻量模糊哈希 `fh2612241`。
//!
//! 算法采用与 TLSH 相近的设计思路：
//!
//! 1. 将输入按 5 字节滑窗经雪崩混合映射到 56 个桶并统计出现次数；
//! 2. 对桶计数排序取四分位数 `q1`/`q2`/`q3`，按 `<= q1`、`<= q2`、`<= q3`、`> q3`
//!    将每个桶量化为 `0..=3` 四个等级（每桶 2 位，共 112 位）；
//! 3. 在剩余 16 位头部中编码 8 位对数长度码与两个 4 位分位数比值（`q1/q3`、`q2/q3`）；
//! 4. 若输入长度小于 32 字节，或桶计数退化（`q3 == 0` 或 `q1 == q3`，例如纯重复/单一周期数据），
//!    返回 `None`，对应 TLSH 的 `TNULL` 语义。
//!
//! 差异度综合三部分：量化桶向量按 `{0,1,2,6}` 权重累计的桶差、对数长度差以及分位数比值差，
//! 经缩放后截断到 `0..=255`。该哈希用于相似性比较，不是密码学哈希；作为非标准自研实现，
//! 其输出与参数不承诺跨版本稳定。

use lib_unknown_polymorphism::poly;

/// 最小有效输入长度（字节）。
const MIN_LEN: usize = 32;

/// 桶数量；每个桶占 `u128` 中的 2 位（共 112 位）。
const BUCKETS: usize = 56;

/// 长度码在 `u128` 中的起始位偏移（紧随 56 个 2 位桶之后）。
const LEN_SHIFT: u32 = 112;

/// `q1/q3` 比值在 `u128` 中的起始位偏移。
const Q1_SHIFT: u32 = 120;

/// `q2/q3` 比值在 `u128` 中的起始位偏移。
const Q2_SHIFT: u32 = 124;

/// 单次快路径分块最多处理的窗口数，确保分块内 `u32` 计数不溢出。
const CHUNK_WINDOWS: usize = 1 << 30;

/// 槽位 0..=3 之间差异的权重表（与 TLSH 的桶差权重一致：跨越两极 `0 <-> 3` 权重最高）。
const BUCKET_COST: [u32; 4] = [0, 1, 2, 6];

/// 将 5 字节滑窗（前 4 字节小端 `lo` + 第 5 字节 `b4`）雪崩混合后映射到 `0..BUCKETS`。
#[poly(inline = 0.9)]
fn bucket_from_window(lo: u32, b4: u8) -> usize {
    let mut x = lo ^ u32::from(b4).wrapping_mul(0x9e37_79b1);
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    ((u64::from(x) * BUCKETS as u64) >> 32) as usize
}

/// 以 8 字节读取一次处理 4 个重叠的 5 字节窗口的快速桶计数。
///
/// 调用方需保证输入窗口数不超过 `u32::MAX`（由 [`count_buckets_chunked`] 分块保证）。
#[poly(inline = 0.6)]
fn count_buckets_fast(data: &[u8]) -> [u32; BUCKETS] {
    let mut b0 = [0_u32; BUCKETS];
    let mut b1 = [0_u32; BUCKETS];
    let mut b2 = [0_u32; BUCKETS];
    let mut b3 = [0_u32; BUCKETS];
    let mut i = 0usize;
    let limit = data.len().saturating_sub(7);
    while i < limit {
        let q = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        b0[bucket_from_window(q as u32, (q >> 32) as u8)] += 1;
        b1[bucket_from_window((q >> 8) as u32, (q >> 40) as u8)] += 1;
        b2[bucket_from_window((q >> 16) as u32, (q >> 48) as u8)] += 1;
        b3[bucket_from_window((q >> 24) as u32, (q >> 56) as u8)] += 1;
        i += 4;
    }
    for window in data[i..].windows(5) {
        let lo = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        b0[bucket_from_window(lo, window[4])] += 1;
    }
    let mut counts = [0_u32; BUCKETS];
    for j in 0..BUCKETS {
        counts[j] = b0[j] + b1[j] + b2[j] + b3[j];
    }
    counts
}

/// 通过重叠分块累加 64 位桶计数，避免超长输入饱和或溢出。
#[poly(inline = 0.4)]
fn count_buckets_chunked(data: &[u8], chunk_windows: usize) -> [u64; BUCKETS] {
    let mut counts = [0_u64; BUCKETS];
    let chunk_windows = chunk_windows.max(1);
    let mut offset = 0usize;
    while offset.saturating_add(5) <= data.len() {
        let end = offset
            .saturating_add(chunk_windows)
            .saturating_add(4)
            .min(data.len());
        let chunk = count_buckets_fast(&data[offset..end]);
        for j in 0..BUCKETS {
            counts[j] += u64::from(chunk[j]);
        }
        if end == data.len() {
            return counts;
        }
        offset = offset.saturating_add(chunk_windows);
    }
    counts
}

/// 复制并插入排序桶计数，返回三个四分位阈值 `(q1, q2, q3)`。
#[poly(inline = 0.75)]
fn quartiles(counts: &[u64; BUCKETS]) -> (u64, u64, u64) {
    let mut sorted = *counts;
    for i in 1..BUCKETS {
        let key = sorted[i];
        let mut j = i;
        while j > 0 && sorted[j - 1] > key {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = key;
    }
    (
        sorted[BUCKETS / 4],
        sorted[BUCKETS / 2],
        sorted[(BUCKETS * 3) / 4],
    )
}

/// 将输入长度编码为 8 位对数码：以 32 字节为原点、每倍增长度增加 8 级，饱和于 255。
#[poly(inline = 0.85)]
fn length_code(len: usize) -> u8 {
    if len < MIN_LEN {
        return 0;
    }
    let e = usize::BITS - 1 - len.leading_zeros();
    if e < 5 {
        return 0;
    }
    let mantissa = ((len >> (e - 3)) & 7) as u32;
    let code = (e - 5) * 8 + mantissa;
    if code > 255 { 255 } else { code as u8 }
}

/// 将分位数 `q` 相对 `q3` 的比例量化为 `0..=15` 的四位值。
#[poly(inline = 0.8)]
fn quantize_ratio(q: u64, q3: u64) -> u8 {
    if q3 == 0 {
        return 0;
    }
    let ratio = (u128::from(q) * 15) / u128::from(q3);
    if ratio > 15 { 15 } else { ratio as u8 }
}

/// 四位无符号量上的环形距离（模 16），与 TLSH 分位数比值差的计算一致。
#[poly(inline = 0.85)]
fn mod_diff16(a: u8, b: u8) -> u32 {
    let d = u32::from(a.abs_diff(b));
    d.min(16 - d)
}

/// 分位数比值差的代价：相邻或相等代价很低，较大偏移按线性放大。
#[poly(inline = 0.85)]
fn ratio_cost(d: u32) -> u32 {
    if d <= 1 { d } else { 12 * (d - 1) }
}

/// 计算输入的 128 位轻量模糊哈希。
///
/// 输入长度小于 32 字节，或桶计数退化（`q3 == 0` 或 `q1 == q3`，典型于纯重复、短周期
/// 周期串及完全均匀计数）时返回 `None`。
///
/// 摘要布局（`u128` 位序，最低位为 bit 0）：
/// - bit `0..112`：56 个桶的 2 位量化值（桶 `i` 位于 `2*i..2*i+2`）；
/// - bit `112..120`：8 位对数长度码；
/// - bit `120..124`：`q1/q3` 比值（`0..=15`）；
/// - bit `124..128`：`q2/q3` 比值（`0..=15`）。
///
/// 该哈希用于相似性比较，不是密码学哈希，且输出不承诺跨版本稳定。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_hash::fh2612241::fh2612241_calc;
///
/// let data = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-";
/// assert!(fh2612241_calc(data).is_some());
/// assert!(fh2612241_calc(&data[..31]).is_none());
/// assert!(fh2612241_calc(&[0_u8; 64]).is_none());
/// ```
#[poly]
pub fn fh2612241_calc(data: &[u8]) -> Option<u128> {
    if data.len() < MIN_LEN {
        return None;
    }
    let counts = count_buckets_chunked(data, CHUNK_WINDOWS);
    let (q1, q2, q3) = quartiles(&counts);
    if q3 == 0 || q1 == q3 {
        return None;
    }

    let mut out = 0_u128;
    for (i, &count) in counts.iter().enumerate() {
        let bucket = if count <= q1 {
            0_u128
        } else if count <= q2 {
            1
        } else if count <= q3 {
            2
        } else {
            3
        };
        out |= bucket << (i * 2);
    }
    out |= u128::from(length_code(data.len())) << LEN_SHIFT;
    out |= u128::from(quantize_ratio(q1, q3)) << Q1_SHIFT;
    out |= u128::from(quantize_ratio(q2, q3)) << Q2_SHIFT;
    Some(out)
}

/// 计算两个 `fh2612241` 摘要之间的差异度。
///
/// 差异度由三部分组成：
/// - 56 个 2 位量化桶的差值权重和（桶值差 `0/1/2/3` 分别对应权重 `0/1/2/6`）；
/// - 8 位长度码之差：差 1 计 1，其它差值计 `3 * d`；
/// - 两个 4 位分位数比值的模 16 环形差：差 `0/1` 计 `0/1`，其它计 `12 * (d - 1)`。
///
/// 合计值按 `6/5` 缩放后截断到 `0..=255`。相同摘要返回 `0`，数值越大表示差异越大；
/// 差异度随摘要布局和算法版本确定，不承诺跨版本稳定。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_hash::fh2612241::{fh2612241_calc, fh2612241_diff};
///
/// let h1 = fh2612241_calc(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-").unwrap();
/// let h2 = fh2612241_calc(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+!").unwrap();
/// assert_eq!(fh2612241_diff(h1, h1), 0);
/// assert_eq!(fh2612241_diff(h1, h2), fh2612241_diff(h2, h1));
/// ```
#[poly]
pub fn fh2612241_diff(h1: u128, h2: u128) -> u8 {
    if h1 == h2 {
        return 0;
    }
    let mut total = 0u32;
    for i in 0..BUCKETS {
        let a = ((h1 >> (i * 2)) & 3) as usize;
        let b = ((h2 >> (i * 2)) & 3) as usize;
        total += BUCKET_COST[a.abs_diff(b)];
    }
    let l1 = ((h1 >> LEN_SHIFT) & 0xff) as u8;
    let l2 = ((h2 >> LEN_SHIFT) & 0xff) as u8;
    let ld = u32::from(l1.abs_diff(l2));
    match ld {
        0 => {}
        1 => total += 1,
        _ => total += 3 * ld,
    }
    let q1a = ((h1 >> Q1_SHIFT) & 0x0f) as u8;
    let q1b = ((h2 >> Q1_SHIFT) & 0x0f) as u8;
    let q2a = ((h1 >> Q2_SHIFT) & 0x0f) as u8;
    let q2b = ((h2 >> Q2_SHIFT) & 0x0f) as u8;
    total += ratio_cost(mod_diff16(q1a, q1b));
    total += ratio_cost(mod_diff16(q2a, q2b));

    let scaled = (total * 6 + 2) / 5;
    if scaled > 255 { 255 } else { scaled as u8 }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = include_bytes!("../README.md");

    fn fill_sample_with(buf: &mut [u8], seed: u64) {
        let mut state = seed;
        for byte in buf {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 56) as u8;
        }
    }

    fn fill_sample(buf: &mut [u8]) {
        fill_sample_with(buf, 0x1234_5678_9abc_def0);
    }

    fn fill_repeat(buf: &mut [u8], pattern: &[u8]) {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
        }
    }

    fn count_buckets_naive(data: &[u8]) -> [u64; BUCKETS] {
        let mut counts = [0_u64; BUCKETS];
        for window in data.windows(5) {
            let lo = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
            counts[bucket_from_window(lo, window[4])] += 1;
        }
        counts
    }

    fn unpack_body(h: u128) -> [u8; BUCKETS] {
        let mut body = [0_u8; BUCKETS];
        for (i, slot) in body.iter_mut().enumerate() {
            *slot = ((h >> (i * 2)) & 3) as u8;
        }
        body
    }

    #[test]
    fn calc_rejects_short_and_low_variation_inputs() {
        let mut buf = [0_u8; MIN_LEN];
        fill_sample(&mut buf);
        for len in 0..MIN_LEN {
            assert!(fh2612241_calc(&buf[..len]).is_none(), "len = {len}");
        }
        assert!(fh2612241_calc(&buf).is_some());

        assert!(fh2612241_calc(&[0_u8; 1024]).is_none());
        assert!(fh2612241_calc(&[b'A'; 1024]).is_none());
        let mut periodic = [0_u8; 1200];
        fill_repeat(&mut periodic, b"abc");
        assert!(fh2612241_calc(&periodic).is_none());
        fill_repeat(&mut periodic, b"0123456789");
        assert!(fh2612241_calc(&periodic).is_none());
    }

    #[test]
    fn bucket_count_paths_and_chunking_agree() {
        let mut buf = [0_u8; 4096];
        fill_sample(&mut buf);
        for len in [32, 33, 34, 35, 36, 37, 63, 64, 257, 1024, 4096] {
            let data = &buf[..len];
            let naive = count_buckets_naive(data);
            let fast = count_buckets_fast(data);
            for j in 0..BUCKETS {
                assert_eq!(u64::from(fast[j]), naive[j], "fast mismatch len = {len}");
            }
            for chunk_windows in [1, 2, 7, 8, 9, 13, 64, 512, CHUNK_WINDOWS] {
                let chunked = count_buckets_chunked(data, chunk_windows);
                assert_eq!(chunked, naive, "len = {len}, chunk = {chunk_windows}");
            }
            let total: u64 = naive.iter().copied().sum();
            assert_eq!(total as usize, len - 4, "len = {len}");
        }
    }

    #[test]
    fn bucket_mixing_spreads_samples() {
        let mut buf = [0_u8; 4096];
        fill_sample(&mut buf);
        let counts = count_buckets_naive(&buf);
        let used = counts.iter().filter(|&&c| c > 0).count();
        assert_eq!(used, BUCKETS);
        let min = *counts.iter().min().unwrap();
        let max = *counts.iter().max().unwrap();
        assert!(min > 0 && max < min * 3, "min = {min}, max = {max}");
    }

    #[test]
    fn header_and_quantization_helpers() {
        assert_eq!(length_code(0), 0);
        assert_eq!(length_code(31), 0);
        assert_eq!(length_code(32), 0);
        assert_eq!(length_code(63), 7);
        assert_eq!(length_code(64), 8);
        assert_eq!(length_code(4096), 8 * 7);
        // 32 位 `usize` 的最大长度（2^32 - 1）对应长度码 215；64 位可饱和到 255。
        let max_code = ((usize::BITS - 1 - 5) * 8 + 7).min(255) as u8;
        assert_eq!(length_code(usize::MAX), max_code);

        assert_eq!(quantize_ratio(0, 10), 0);
        assert_eq!(quantize_ratio(5, 10), 7);
        assert_eq!(quantize_ratio(10, 10), 15);
        assert_eq!(quantize_ratio(1, 0), 0);

        assert_eq!(mod_diff16(0, 1), 1);
        assert_eq!(mod_diff16(0, 15), 1);
        assert_eq!(mod_diff16(0, 8), 8);
        assert_eq!(ratio_cost(0), 0);
        assert_eq!(ratio_cost(1), 1);
        assert_eq!(ratio_cost(2), 12);
        assert_eq!(ratio_cost(8), 84);

        let counts = [5_u64; BUCKETS];
        assert_eq!(quartiles(&counts), (5, 5, 5));
        let counts = [0_u64; BUCKETS];
        assert_eq!(quartiles(&counts), (0, 0, 0));
    }

    #[test]
    fn digest_layout_and_length_sensitivity() {
        let mut base = [0_u8; 2048];
        fill_sample(&mut base);
        let h = fh2612241_calc(&base).unwrap();
        assert_eq!(((h >> LEN_SHIFT) & 0xff) as u8, length_code(base.len()));
        let body = unpack_body(h);
        assert!(body.contains(&0));
        assert!(body.contains(&3));
        assert!(((h >> Q1_SHIFT) & 0x0f) <= ((h >> Q2_SHIFT) & 0x0f));

        let mut doubled = [0_u8; 4096];
        doubled[..2048].copy_from_slice(&base);
        doubled[2048..].copy_from_slice(&base);
        let h2 = fh2612241_calc(&doubled).unwrap();
        let mut quadrupled = [0_u8; 8192];
        for chunk in quadrupled.as_chunks_mut::<2048>().0 {
            chunk.copy_from_slice(&base);
        }
        let h4 = fh2612241_calc(&quadrupled).unwrap();
        assert_ne!(h, h2);
        assert!(fh2612241_diff(h, h2) >= 20);
        assert!(fh2612241_diff(h, h4) > fh2612241_diff(h, h2));
    }

    #[test]
    fn diff_properties() {
        let mut a = [0_u8; 4096];
        let mut b = [0_u8; 4096];
        fill_sample(&mut a);
        fill_sample(&mut b);
        for byte in &mut b {
            *byte = byte.wrapping_mul(31).wrapping_add(7);
        }
        let ha = fh2612241_calc(&a).unwrap();
        let hb = fh2612241_calc(&b).unwrap();

        assert_eq!(fh2612241_diff(ha, ha), 0);
        assert_eq!(fh2612241_diff(0, 0), 0);
        assert_eq!(fh2612241_diff(ha, hb), fh2612241_diff(hb, ha));
        assert!(fh2612241_diff(ha, hb) > 100);
        assert_eq!(fh2612241_diff(0, u128::MAX), 255);
        assert_eq!(fh2612241_diff(u128::MAX, u128::MAX), 0);
        for (x, y) in [(ha, hb), (ha, 0), (hb, u128::MAX), (1, 2)] {
            let d = fh2612241_diff(x, y);
            assert_eq!(d, fh2612241_diff(y, x));
        }
    }

    #[test]
    fn scenario_separation_matches_tlsh_profile() {
        let mut randoms = [[0_u8; 2048]; 4];
        for (i, buf) in randoms.iter_mut().enumerate() {
            fill_sample_with(buf, 0x1234_5678_9abc_def0 ^ ((i as u64 + 1) * 0x9e37_79b9));
        }
        let hashes: [u128; 4] = core::array::from_fn(|i| fh2612241_calc(&randoms[i]).unwrap());
        let mut rand_sum = 0_u32;
        let mut rand_pairs = 0_u32;
        for i in 0..hashes.len() {
            for j in i + 1..hashes.len() {
                let d = fh2612241_diff(hashes[i], hashes[j]);
                assert!(d > 60, "random pair {i}-{j} too close: {d}");
                rand_sum += u32::from(d);
                rand_pairs += 1;
            }
        }
        assert!(
            rand_sum / rand_pairs > 90,
            "random-vs-random mean too low: {}",
            rand_sum / rand_pairs
        );

        // 文本 vs 随机：高差异；相似文本：低差异；不相关文本：高差异。
        let base = &TEXT[..2048];
        let mut modified = [0_u8; 2048];
        modified.copy_from_slice(base);
        for offset in [17, 401, 977, 1500] {
            modified[offset] ^= 0x20;
        }
        let unrelated = &TEXT[2048..4096];
        let h_base = fh2612241_calc(base).unwrap();
        let h_mod = fh2612241_calc(&modified).unwrap();
        let h_unrel = fh2612241_calc(unrelated).unwrap();
        let h_rand = fh2612241_calc(&randoms[0]).unwrap();

        let d_similar = fh2612241_diff(h_base, h_mod);
        let d_unrelated = fh2612241_diff(h_base, h_unrel);
        let d_text_random = fh2612241_diff(h_base, h_rand);
        assert!(
            d_similar < 40,
            "similar text distance too high: {d_similar}"
        );
        assert!(
            d_unrelated > 60,
            "unrelated text distance too low: {d_unrelated}"
        );
        assert!(
            d_text_random > 100,
            "text-random distance too low: {d_text_random}"
        );
        assert!(d_similar * 3 < d_unrelated);
    }
}
