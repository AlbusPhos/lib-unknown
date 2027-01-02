// SPDX-License-Identifier: MPL-2.0
// src/crypto/core.rs

use lib_unknown_errors::{ErrType, Result, ensure};
#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;
/// S/P 置换盒：`DYB` 双向查表结构、静态盒常量与 `gen_p`/`gen_s` 随机盒生成。
pub mod boxs;
/// 定宽模乘逆元（Newton–Raphson 精度倍增），提供 `u8`–`u128` 五种宽度。
pub mod inv_mul;
/// 乘法混合函数族（编译期多态实现选择）。
pub mod mix;
/// 基于模 `2^w` 二次置换与仿射可逆映射的可逆混合函数族（`mix8_2612183`–`mix128_2612183` 及逆函数）。
pub mod mix2612183;
/// 常数时间填充与去填充（PKCS#7 / ISO 7816-4）。
pub mod padding;
/// 循环左移/右移的替身实现族（基于 IEEE-754 浮点代数，规避典型 `rol`/`ror` 指令模式）。
pub mod rotate;
/// 伪随机置换函数族（`rp2612181_64` / `rp2612181_128` / `rpp2612181_128` 等）。
pub mod rp2612181;
/// 异或运算的浮点代数替身实现族。
pub mod xor;

/// 以 `s` 为种子做无偏洗牌（Lemire 无偏取模 + `rp2612181_128` 伪随机置换）。
/// 只能由[`unshuffle_with`]以同一种子还原。
pub fn shuffle_with<T, U>(mut table: U, mut s: u128) -> U
where
    U: AsMut<[T]>,
{
    let slice = table.as_mut();
    let len = slice.len();
    if len <= 1 {
        return table;
    }
    s = s.wrapping_add(0x15754638f880658ac9242c12a7b762cc);

    let add: u128 = lib_unknown_polymorphism::poly_branch! {
        weight(1) => { const ADD: u128 = 0x67348a87a10ad1111b8856013e3d71u128; ADD },
        weight(1) => { static ADD: u128 = 0x67348a87a10ad1111b8856013e3d71u128; ADD },
    };

    let ptr = slice.as_mut_ptr();

    for i in (1..len).rev() {
        let bound = (i + 1) as u64;

        let mut local_s = s.wrapping_add((i as u128).wrapping_mul(core::hint::black_box(add)));

        let mut r = (rp2612181::rp2612181_128(local_s) as u64) as u128;
        let mut m = r * (bound as u128);
        let mut l = m as u64;

        if l < bound {
            let t = bound.wrapping_neg() % bound;
            while l < t {
                local_s = local_s.wrapping_add(core::hint::black_box(add));
                r = (rp2612181::rp2612181_128(local_s) as u64) as u128;
                m = r * (bound as u128);
                l = m as u64;
            }
        }

        let j = (m >> 64) as usize;
        // SAFETY: `ptr` 指向长度为 `len` 的切片底层内存；`i < len`，且
        // `j = (r × bound) >> 64 < bound = i + 1 ≤ len`（Lemire 无偏取模范围），
        // 两个交换地址均不会越界。
        unsafe {
            core::ptr::swap(ptr.add(i), ptr.add(j));
        }
    }
    table
}

/// 对应的逆函数：循环体代码与正向 100% 相同，仅仅把 (1..len).rev() 改成 1..len
pub fn unshuffle_with<T, U>(mut table: U, mut s: u128) -> U
where
    U: AsMut<[T]>,
{
    let slice = table.as_mut();
    let len = slice.len();
    if len <= 1 {
        return table;
    }
    s = s.wrapping_add(0x15754638f880658ac9242c12a7b762cc);

    let add: u128 = lib_unknown_polymorphism::poly_branch! {
        weight(1) => { const ADD: u128 = 0x67348a87a10ad1111b8856013e3d71u128; ADD },
        weight(1) => { static ADD: u128 = 0x67348a87a10ad1111b8856013e3d71u128; ADD },
    };

    let ptr = slice.as_mut_ptr();

    for i in 1..len {
        let bound = (i + 1) as u64;

        let mut local_s = s.wrapping_add((i as u128).wrapping_mul(core::hint::black_box(add)));

        let mut r = (rp2612181::rp2612181_128(local_s) as u64) as u128;
        let mut m = r * (bound as u128);
        let mut l = m as u64;

        if l < bound {
            let t = bound.wrapping_neg() % bound;
            while l < t {
                local_s = local_s.wrapping_add(core::hint::black_box(add));
                r = (rp2612181::rp2612181_128(local_s) as u64) as u128;
                m = r * (bound as u128);
                l = m as u64;
            }
        }

        let j = (m >> 64) as usize;
        // SAFETY: `ptr` 指向长度为 `len` 的切片底层内存；`i < len`，且
        // `j = (r × bound) >> 64 < bound = i + 1 ≤ len`（Lemire 无偏取模范围），
        // 两个交换地址均不会越界。
        unsafe {
            core::ptr::swap(ptr.add(i), ptr.add(j));
        }
    }
    table
}

/// 以 volatile 写入清零字节切片，避免编译器消除临时敏感数据。
#[cfg(any(feature = "crypto-chacha20", feature = "crypto-aac2612182"))]
#[poly]
pub(crate) fn volatile_wipe_u8(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` 指向切片内有效且对齐的内存。
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// 以 volatile 写入清零 `u32` 切片。
#[cfg(feature = "crypto-chacha20")]
#[poly]
pub(crate) fn volatile_wipe_u32(buf: &mut [u32]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` 指向切片内有效且对齐的内存。
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// 以 volatile 写入清零 `u64` 切片。
#[cfg(feature = "crypto-aac2612182")]
#[poly]
pub(crate) fn volatile_wipe_u64(buf: &mut [u64]) {
    for word in buf.iter_mut() {
        // SAFETY: `word` 指向切片内有效且对齐的内存。
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// 长度为 `N` 字节的密钥构造 trait：让整数、数组、切片等源类型能统一进入密码原语。
pub trait Key<const N: usize>: Sized {
    /// 将输入转换为长度为 `N` 字节的密钥。
    ///
    /// - `lenient = false`（严格模式）：要求源类型的字节宽度必须严格等于 `N`，否则返回 [`ErrType::InvalidKeyLength`]。
    /// - `lenient = true`（宽松模式）：允许字节宽度不匹配；不足 `N` 字节时在高位补 `0`，超出 `N` 字节时截断。
    ///   crate 内的 ChaCha20 封装使用严格模式（`lenient = false`），长度不符会返回错误；
    ///   AAC2612181 / AAC2612182 封装使用宽松模式（`lenient = true`），长度不符时补零或截断。
    ///
    /// 整数类型统一使用小端编码；其中 `usize` 固定零扩展为 `u64`、`isize`
    /// 固定符号扩展为 `i64` 后再编码，确保同一数值在 32/64 位平台产生一致密钥。
    ///
    /// # Errors
    ///
    /// - 当 `lenient` 为 `false` 且源字节宽度不等于 `N` 时返回
    ///   [`ErrType::InvalidKeyLength`]。
    fn into_key(self, lenient: bool) -> Result<[u8; N]>;
}

#[inline]
fn bytes_to_key<const N: usize>(src: &[u8], lenient: bool) -> Result<[u8; N]> {
    if !lenient {
        ensure!(
            src.len() == N,
            ErrType::InvalidKeyLength {
                expected: N,
                actual: src.len(),
            }
        );
    }

    let mut key = [0u8; N];
    let len = N.min(src.len());
    key[..len].copy_from_slice(&src[..len]);
    Ok(key)
}

impl<const N: usize, const M: usize> Key<N> for [u8; M] {
    #[inline]
    fn into_key(self, lenient: bool) -> Result<[u8; N]> {
        bytes_to_key(&self, lenient)
    }
}
impl<const N: usize, const M: usize> Key<N> for &[u8; M] {
    #[inline]
    fn into_key(self, lenient: bool) -> Result<[u8; N]> {
        bytes_to_key(self.as_slice(), lenient)
    }
}
impl<const N: usize> Key<N> for &[u8] {
    #[inline]
    fn into_key(self, lenient: bool) -> Result<[u8; N]> {
        bytes_to_key(self, lenient)
    }
}
macro_rules! impl_key_int {
    ($($t:ty),*) => {
        $(
            impl<const N: usize> Key<N> for $t {
                #[inline]
                fn into_key(self, lenient: bool) -> Result<[u8; N]> {
                    bytes_to_key(&self.to_le_bytes(), lenient)
                }
            }
        )*
    };
}

impl_key_int!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

// 指针宽度类型统一按固定 8 字节编码：
// - `usize` 零扩展为 `u64` 后小端编码；
// - `isize` 符号扩展为 `i64` 后小端编码。
// 这样同一数值在 32 位与 64 位平台得到相同密钥字节，避免负 `isize` 或
// 高位数据因 `to_le_bytes()` 宽度不同而产生跨平台密钥差异。
impl<const N: usize> Key<N> for usize {
    #[inline]
    fn into_key(self, lenient: bool) -> Result<[u8; N]> {
        bytes_to_key(&(self as u64).to_le_bytes(), lenient)
    }
}

impl<const N: usize> Key<N> for isize {
    #[inline]
    fn into_key(self, lenient: bool) -> Result<[u8; N]> {
        bytes_to_key(&(self as i64).to_le_bytes(), lenient)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    #[test]
    fn test_pointer_sized_keys_are_width_independent() {
        let u_key: [u8; 8] = 0x1122_3344usize.into_key(true).unwrap();
        assert_eq!(u_key, 0x1122_3344u64.to_le_bytes());

        let s_key: [u8; 8] = (-1isize).into_key(true).unwrap();
        assert_eq!(s_key, (-1i64).to_le_bytes());
        assert_eq!(s_key, [0xff; 8]);

        let u_key16: [u8; 16] = 1usize.into_key(true).unwrap();
        assert_eq!(u_key16, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_unshuffle_with() {
        let t1 = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48,
        ];

        let mut t2 = t1;

        for i in 0..100 {
            t2 = shuffle_with(t2, i);
            assert_ne!(t1, t2);
            t2 = unshuffle_with(t2, i);
            assert_eq!(t1, t2);
        }
    }
}
