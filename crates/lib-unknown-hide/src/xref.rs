// SPDX-License-Identifier: MPL-2.0

//! 静态单切片 xref 阻断原语与宏（`hide-xref` 特性）。
//!
//! 本模块只处理 `&'static str` 与 `&'static [T]` 两类静态单切片引用：
//! 不编码、不改写原始数据字节，只降低静态分析工具通过 xref 直接定位
//! 数据地址与使用点的便利性。

use core::marker::PhantomData;
use lib_unknown_lock::LazyLock;

const MIX_ROUNDS: usize = 5;

const _: () = assert!(usize::BITS <= 64);

/// 64 位 ARX 雪崩混合：仅使用加、循环移位与异或。
#[inline(always)]
const fn arx64(mut x: u64, mut key: u64) -> u64 {
    let mut round = 0u64;
    while round < 2 {
        x = x.wrapping_add(key);
        key = (key ^ x).rotate_left(17);
        x = (x ^ key).rotate_left(29);
        key = key.wrapping_add(x);
        x = x.wrapping_add(round.wrapping_add(1));
        round += 1;
    }
    x ^ key
}

#[inline(always)]
const fn round_key(key: u128, round: usize) -> u64 {
    let lo = key as u64;
    let hi = (key >> 64) as u64;
    arx64(lo ^ (round as u64).wrapping_add(1), hi.rotate_left(31))
}

/// 对 128 位输入执行 5 轮 Feistel 混合，轮函数为 [`arx64`]。
const fn mix128(x: u128, key: u128) -> u128 {
    let mut lo = x as u64;
    let mut hi = (x >> 64) as u64;
    let mut round = 0usize;
    while round < MIX_ROUNDS {
        let rk = round_key(key, round);
        let next_lo = hi;
        let next_hi = lo ^ arx64(hi, rk);
        lo = next_lo;
        hi = next_hi;
        round += 1;
    }
    ((hi as u128) << 64) | lo as u128
}

/// [`mix128`] 的精确逆变换。
const fn inv_mix128(y: u128, key: u128) -> u128 {
    let mut lo = y as u64;
    let mut hi = (y >> 64) as u64;
    let mut round = MIX_ROUNDS;
    while round > 0 {
        round -= 1;
        let rk = round_key(key, round);
        let prev_hi = lo;
        let prev_lo = hi ^ arx64(lo, rk);
        lo = prev_lo;
        hi = prev_hi;
    }
    ((hi as u128) << 64) | lo as u128
}

/// 由调用点种子与偏移派生非零的静态引用偏移量。
#[doc(hidden)]
pub const fn delta(seed: u64, offset: u32) -> usize {
    let mixed = arx64(
        seed ^ (offset as u64).rotate_left(32),
        seed.rotate_left(17) ^ (offset as u64).rotate_left(7),
    );
    let mixed = arx64(mixed, (offset as u64).wrapping_add(seed).rotate_right(13));
    let value = (mixed & 0xffff) as usize;
    if value == 0 { 1 } else { value }
}

/// 不透明运行时偏移还原函数。
#[inline(never)]
fn inner_add(p: *const u8, delta: usize) -> *const u8 {
    p.wrapping_add(core::hint::black_box(delta))
}

#[inline(always)]
fn shift_ptr<const DELTA: usize>(p: *const u8) -> *const u8 {
    let shifted = core::hint::black_box(p.wrapping_sub(DELTA));
    inner_add(shifted, core::hint::black_box(DELTA))
}

/// 经过编译期偏移构造的字符串切片中间态。
#[doc(hidden)]
pub struct ShiftedStr {
    ptr: *const u8,
    len: usize,
}

/// 经过编译期偏移构造的数组切片中间态。
#[doc(hidden)]
pub struct ShiftedSlice<T: 'static> {
    ptr: *const u8,
    len: usize,
    _marker: PhantomData<&'static [T]>,
}

/// 对字符串切片执行编译期偏移 + 运行时还原。
#[doc(hidden)]
#[inline(always)]
pub fn shift_str<const DELTA: usize>(s: &'static str) -> ShiftedStr {
    ShiftedStr {
        ptr: shift_ptr::<DELTA>(s.as_ptr()),
        len: s.len(),
    }
}

/// 对数组切片执行编译期偏移 + 运行时还原。
#[doc(hidden)]
#[inline(always)]
pub fn shift_slice<T: 'static, const DELTA: usize>(s: &'static [T]) -> ShiftedSlice<T> {
    ShiftedSlice {
        ptr: shift_ptr::<DELTA>(s.as_ptr() as *const u8),
        len: s.len(),
        _marker: PhantomData,
    }
}

#[derive(Clone, Copy)]
struct MaskedWord {
    enc: u128,
    key: u128,
}

/// 已编码的字符串引用。
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct MaskedStr(MaskedWord);

/// 已编码的数组切片引用。
#[doc(hidden)]
pub struct MaskedSlice<T: 'static> {
    word: MaskedWord,
    _marker: PhantomData<&'static [T]>,
}

impl<T: 'static> Copy for MaskedSlice<T> {}
impl<T: 'static> Clone for MaskedSlice<T> {
    fn clone(&self) -> Self {
        *self
    }
}

// poly-exempt: 固定不内联以在全部调用点间共享同一份编码逻辑。
#[inline(never)]
fn mask_raw(ptr: *const u8, len: usize, key: u128) -> MaskedWord {
    let addr = ptr.expose_provenance();
    let packed = ((len as u64 as u128) << 64) | (addr as u64 as u128);
    MaskedWord {
        enc: mix128(packed, key),
        key,
    }
}

#[inline(always)]
fn unmask_raw(word: MaskedWord) -> (*const u8, usize) {
    let packed = inv_mix128(word.enc, word.key);
    let addr = packed as u64 as usize;
    let len = (packed >> 64) as u64 as usize;
    (core::ptr::with_exposed_provenance::<u8>(addr), len)
}

/// 将经过偏移还原的字符串切片编码为 [`MaskedStr`]。
#[doc(hidden)]
// poly-exempt: 固定不内联以在全部调用点间共享同一份编码逻辑。
#[inline(never)]
pub fn mask_shifted_str(shifted: ShiftedStr, key: u128) -> MaskedStr {
    MaskedStr(mask_raw(shifted.ptr, shifted.len, key))
}

/// 将经过偏移还原的数组切片编码为 [`MaskedSlice`]。
#[doc(hidden)]
// poly-exempt: 固定不内联以在全部调用点间共享同一份编码逻辑。
#[inline(never)]
pub fn mask_shifted_slice<T: 'static>(shifted: ShiftedSlice<T>, key: u128) -> MaskedSlice<T> {
    MaskedSlice {
        word: mask_raw(shifted.ptr, shifted.len, key),
        _marker: PhantomData,
    }
}

/// 解码 [`MaskedStr`] 并还原为原始 `&'static str`。
///
/// # Panics
///
/// 仅当 `masked` 对应的 `LazyLock` 初始化器发生 panic 并中毒时可能由
/// 上层 [`force3`] 触发 panic；本函数自身不 panic。
#[doc(hidden)]
// poly-exempt: 固定不内联以在全部调用点间共享同一份解码逻辑。
#[inline(never)]
pub fn unmask_str(masked: MaskedStr) -> &'static str {
    let (ptr, len) = unmask_raw(masked.0);
    // SAFETY: `MaskedStr` 只能由 `mask_shifted_str` 从 `shift_str` 产生的
    // 有效 `&'static str` 构造；偏移与 128 位混合均为双射，解码后得到原
    // 字符串的数据指针与长度，且原始字节未被修改，因此仍是有效 UTF-8。
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, len)) }
}

/// 解码 [`MaskedSlice`] 并还原为原始 `&'static [T]`。
///
/// # Panics
///
/// 仅当对应的 `LazyLock` 初始化器发生 panic 并中毒时可能由上层
/// [`force3`] 触发 panic；本函数自身不 panic。
#[doc(hidden)]
// poly-exempt: 固定不内联以在全部调用点间共享同一份解码逻辑。
#[inline(never)]
pub fn unmask_slice<T: 'static>(masked: MaskedSlice<T>) -> &'static [T] {
    let (ptr, len) = unmask_raw(masked.word);
    let ptr = ptr as *const T;
    // SAFETY: `MaskedSlice<T>` 只能由 `mask_shifted_slice::<T>` 从
    // `shift_slice::<T>` 产生的有效 `&'static [T]` 构造；类型参数 `T`
    // 保证不会跨类型还原，解码后得到原切片地址与长度，元素未被修改。
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

/// 三层 `LazyLock` 链的第 1 层类型别名。
#[doc(hidden)]
pub type Lazy1<T> = LazyLock<T>;
/// 三层 `LazyLock` 链的第 2 层类型别名。
#[doc(hidden)]
pub type Lazy2<T> = LazyLock<Lazy1<T>>;
/// 三层 `LazyLock` 链的第 3 层类型别名。
#[doc(hidden)]
pub type Lazy3<T> = LazyLock<Lazy2<T>>;

/// 依次强制完成三层 `LazyLock` 初始化并复制最终值。
///
/// # Panics
///
/// 若任意一层 `LazyLock` 因初始化器 panic 而中毒，本函数会 panic。
#[doc(hidden)]
// poly-exempt: 固定不内联以控制每个使用点的代码体积并保留间接调用链。
#[inline(never)]
pub fn force3<T: Copy>(x: &'static Lazy3<T>) -> T {
    let l2 = LazyLock::force(x);
    let l1 = LazyLock::force(l2);
    *LazyLock::force(l1)
}

/// 对静态字符串字面量/静态 `&str` 做 xref 阻断，返回原始 `&'static str`。
///
/// 原字符串内容与存储位置不变；使用点只引用匿名 `LazyLock` 静态容器，
/// 真正的目标引用被折叠为“目标地址减偏移”且位于三层惰性链最内层。
///
/// # Feature flags
///
/// 需要启用 `"hide-xref"` 特性（该特性蕴含 `"hide-lazy"`）。
///
/// # Examples
///
/// ```rust
/// # #[cfg(feature = "hide-xref")]
/// # fn main() {
/// use lib_unknown_hide::xref_str;
///
/// let s: &'static str = xref_str!("hidden reference");
/// assert_eq!(s, "hidden reference");
/// # }
/// # #[cfg(not(feature = "hide-xref"))]
/// # fn main() {}
/// ```
///
/// # Notes
///
/// - 仅接受字符串字面量或 `'static` 项；传入局部变量会编译失败；
/// - xref 偏移依赖优化构建（release/LTO），debug 构建仍可正确运行但
///   不保证阻断效果；
/// - 不加密字符串内容，`strings` 等字节搜索仍可发现原文。
#[macro_export]
macro_rules! xref_str {
    ($s:expr $(,)?) => {{
        const __K: u128 = $crate::const_random!(u128, "xref.key");
        const __S: u64 = $crate::const_random!(u64, "xref.seed");
        const __O: u32 = $crate::const_random!(u32, "xref.offset");
        const __D: usize = $crate::xref::delta(__S, __O);
        fn __i2() -> $crate::xref::MaskedStr {
            $crate::xref::mask_shifted_str($crate::xref::shift_str::<__D>($s), __K)
        }
        fn __i1() -> $crate::xref::Lazy1<$crate::xref::MaskedStr> {
            $crate::lazy::LazyLock::new(__i2)
        }
        fn __i0() -> $crate::xref::Lazy2<$crate::xref::MaskedStr> {
            $crate::lazy::LazyLock::new(__i1)
        }
        static __X: $crate::xref::Lazy3<$crate::xref::MaskedStr> =
            $crate::lazy::LazyLock::new(__i0);
        $crate::xref::unmask_str($crate::xref::force3::<$crate::xref::MaskedStr>(&__X))
    }};
}

/// 对静态数组/切片字面量做 xref 阻断，返回原始 `&'static [T]`。
///
/// 支持三种输入形式：
///
/// - `xref_array!(T, [a, b, c])`：数组字面量；
/// - `xref_array!(T, [value; N])`：重复数组；
/// - `xref_array!(T, expr)`：`&'static [T; N]` / `&'static [T]` 表达式
///   （例如 `b"..."` 或 `&STATIC_ARR`）。
///
/// 原始数组字节内容与存储位置不变，仅做引用 xref 阻断与指针编码。
///
/// # Feature flags
///
/// 需要启用 `"hide-xref"` 特性（该特性蕴含 `"hide-lazy"`）。
///
/// # Examples
///
/// ```rust
/// # #[cfg(feature = "hide-xref")]
/// # fn main() {
/// use lib_unknown_hide::xref_array;
///
/// let arr: &'static [u32] = xref_array!(u32, [1, 2, 3]);
/// assert_eq!(arr, &[1, 2, 3]);
/// let bytes: &'static [u8] = xref_array!(u8, b"cipher");
/// assert_eq!(bytes, b"cipher");
/// # }
/// # #[cfg(not(feature = "hide-xref"))]
/// # fn main() {}
/// ```
///
/// # Notes
///
/// - 元素表达式需可常量提升为 `'static`（字面量/常量/静态项）；
/// - 仅支持 `'static` 切片，不支持局部变量或可变引用；
/// - 不加密数组内容；优化构建下 xref 阻断效果更佳。
#[macro_export]
macro_rules! xref_array {
    ($t:ty, [$($v:expr),* $(,)?] $(,)?) => {{
        const __K: u128 = $crate::const_random!(u128, "xref.key");
        const __S: u64 = $crate::const_random!(u64, "xref.seed");
        const __O: u32 = $crate::const_random!(u32, "xref.offset");
        const __D: usize = $crate::xref::delta(__S, __O);
        fn __i2() -> $crate::xref::MaskedSlice<$t> {
            let __target: &'static [$t] = &[$($v),*];
            $crate::xref::mask_shifted_slice(
                $crate::xref::shift_slice::<$t, __D>(__target),
                __K,
            )
        }
        fn __i1() -> $crate::xref::Lazy1<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i2)
        }
        fn __i0() -> $crate::xref::Lazy2<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i1)
        }
        static __X: $crate::xref::Lazy3<$crate::xref::MaskedSlice<$t>> =
            $crate::lazy::LazyLock::new(__i0);
        $crate::xref::unmask_slice::<$t>(
            $crate::xref::force3::<$crate::xref::MaskedSlice<$t>>(&__X),
        )
    }};
    ($t:ty, [$v:expr; $n:expr] $(,)?) => {{
        const __K: u128 = $crate::const_random!(u128, "xref.key");
        const __S: u64 = $crate::const_random!(u64, "xref.seed");
        const __O: u32 = $crate::const_random!(u32, "xref.offset");
        const __D: usize = $crate::xref::delta(__S, __O);
        fn __i2() -> $crate::xref::MaskedSlice<$t> {
            let __target: &'static [$t] = &[$v; $n];
            $crate::xref::mask_shifted_slice(
                $crate::xref::shift_slice::<$t, __D>(__target),
                __K,
            )
        }
        fn __i1() -> $crate::xref::Lazy1<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i2)
        }
        fn __i0() -> $crate::xref::Lazy2<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i1)
        }
        static __X: $crate::xref::Lazy3<$crate::xref::MaskedSlice<$t>> =
            $crate::lazy::LazyLock::new(__i0);
        $crate::xref::unmask_slice::<$t>(
            $crate::xref::force3::<$crate::xref::MaskedSlice<$t>>(&__X),
        )
    }};
    ($t:ty, $arr:expr $(,)?) => {{
        const __K: u128 = $crate::const_random!(u128, "xref.key");
        const __S: u64 = $crate::const_random!(u64, "xref.seed");
        const __O: u32 = $crate::const_random!(u32, "xref.offset");
        const __D: usize = $crate::xref::delta(__S, __O);
        fn __i2() -> $crate::xref::MaskedSlice<$t> {
            let __target: &'static [$t] = $arr;
            $crate::xref::mask_shifted_slice(
                $crate::xref::shift_slice::<$t, __D>(__target),
                __K,
            )
        }
        fn __i1() -> $crate::xref::Lazy1<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i2)
        }
        fn __i0() -> $crate::xref::Lazy2<$crate::xref::MaskedSlice<$t>> {
            $crate::lazy::LazyLock::new(__i1)
        }
        static __X: $crate::xref::Lazy3<$crate::xref::MaskedSlice<$t>> =
            $crate::lazy::LazyLock::new(__i0);
        $crate::xref::unmask_slice::<$t>(
            $crate::xref::force3::<$crate::xref::MaskedSlice<$t>>(&__X),
        )
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    #[test]
    fn mix128_roundtrip_and_avalanche() {
        let keys = [
            0u128,
            1,
            u128::MAX,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        ];
        let inputs = [
            0u128,
            1,
            u64::MAX as u128,
            (u64::MAX as u128) << 64,
            u128::MAX,
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
        ];
        for key in keys {
            for x in inputs {
                assert_eq!(inv_mix128(mix128(x, key), key), x);
            }
            let mut state = 0xdead_beef_cafe_babe_u64;
            for _ in 0..64 {
                let x = ((lcg(&mut state) as u128) << 64) | lcg(&mut state) as u128;
                assert_eq!(inv_mix128(mix128(x, key), key), x);
            }
        }

        // 粗略雪崩检查：单比特翻转后输出平均应有大量位变化。
        let key = 0x0f1e_2d3c_4b5a_6978_8796_a5b4_c3d2_e1f0_u128;
        let mut total_diff = 0u32;
        let mut samples = 0u32;
        for bit in 0..128u32 {
            let base = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210_u128;
            let flipped = base ^ (1u128 << bit);
            total_diff += (mix128(base, key) ^ mix128(flipped, key)).count_ones();
            samples += 1;
        }
        assert!(total_diff / samples >= 40);
    }

    #[test]
    fn delta_is_nonzero_and_bounded() {
        let mut state = 1u64;
        for _ in 0..256 {
            let seed = lcg(&mut state);
            let offset = lcg(&mut state) as u32;
            let d = delta(seed, offset);
            assert!((1..=0xffff).contains(&d));
        }
        // 固定种子与偏移也必须稳定非零。
        assert!((1..=0xffff).contains(&delta(0, 0)));
        assert!((1..=0xffff).contains(&delta(u64::MAX, u32::MAX)));
    }

    #[test]
    fn mask_and_shift_roundtrip() {
        let s = "roundtrip-string";
        let shifted = shift_str::<0x1234>(s);
        let masked = mask_shifted_str(shifted, 0xdead_beef_cafe_babe_0123_4567_89ab_cdef);
        assert_eq!(unmask_str(masked), s);

        static ARR: [u32; 4] = [1, 2, 3, 4];
        let shifted = shift_slice::<u32, 0x4321>(&ARR);
        let masked = mask_shifted_slice(shifted, 0x1111_2222_3333_4444_5555_6666_7777_8888);
        assert_eq!(unmask_slice(masked), &ARR);
    }

    #[test]
    fn xref_str_forms() {
        let empty: &'static str = crate::xref_str!("");
        assert_eq!(empty, "");
        let s: &'static str = crate::xref_str!("SECRET_STRING_TEST");
        assert_eq!(s, "SECRET_STRING_TEST");
        let same1: &'static str = crate::xref_str!("SAME_LITERAL");
        let same2: &'static str = crate::xref_str!("SAME_LITERAL");
        assert_eq!(same1, "SAME_LITERAL");
        assert_eq!(same2, "SAME_LITERAL");
        let unicode: &'static str = crate::xref_str!("你好，xref");
        assert_eq!(unicode, "你好，xref");
        const CONST_STR: &str = "const-str";
        assert_eq!(crate::xref_str!(CONST_STR), "const-str");
        static STATIC_STR: &str = "static-str";
        assert_eq!(crate::xref_str!(STATIC_STR), "static-str");
    }

    #[test]
    fn xref_array_forms() {
        let arr: &'static [u32] = crate::xref_array!(u32, [1, 2, 3]);
        assert_eq!(arr, &[1, 2, 3]);
        let repeat: &'static [u8] = crate::xref_array!(u8, [0x5a; 16]);
        assert_eq!(repeat, &[0x5a; 16]);
        let empty: &'static [u8] = crate::xref_array!(u8, []);
        assert!(empty.is_empty());
        let bytes: &'static [u8] = crate::xref_array!(u8, b"ciphertext");
        assert_eq!(bytes, b"ciphertext");
        static STATIC_ARR: [u16; 2] = [7, 8];
        let stat: &'static [u16] = crate::xref_array!(u16, &STATIC_ARR);
        assert_eq!(stat, &[7, 8]);
        assert_eq!(stat.as_ptr(), STATIC_ARR.as_ptr());
    }

    #[test]
    fn xref_str_is_thread_safe() {
        let mut handles = std::vec::Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                for _ in 0..32 {
                    assert_eq!(crate::xref_str!("concurrent-secret"), "concurrent-secret");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker");
        }
    }
}
