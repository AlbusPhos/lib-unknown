// SPDX-License-Identifier: MPL-2.0

#![doc = include_str!("../README.md")]
#![allow(clippy::needless_doctest_main)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "hide-xref")]
/// 静态单切片 xref 阻断原语与宏（`xref_str!` / `xref_array!`）。
pub mod xref;

#[cfg(test)]
extern crate std;

/// 在编译期生成一个由内部种子、调用位置与调用序号共同派生的伪随机整数。
///
/// 支持 `const_random!()`（默认 `u64`）、`const_random!(Type)` 与
/// `const_random!(Type, "salt")` 三种形式；结果可保存到 `const`/`static`。
///
/// 过程宏实现位于 `lib-unknown-polymorphism`，本 crate 转发以保持
/// `lib_unknown_hide::const_random!` 与 `hide_array!` 内部路径兼容。
pub use lib_unknown_polymorphism::const_random;

#[cfg(feature = "hide-lazy")]
/// 惰性容器，供 `hide_array_lazy!` 展开使用。
pub use lib_unknown_lock as lazy;

/// 将一个常量数组以 XOR 掩码形式存入 `.rodata`，并在运行时经 `black_box` 还原。
///
/// 适用于整数数组；返回值类型为 `[$t; N]`；const fn可用。
#[macro_export]
macro_rules! hide_array {
    ($t:ty, []) => {{
        let __empty: [$t; 0] = [];
        ::core::hint::black_box(__empty)
    }};
    ($t:ty, [$($val:expr),+ $(,)?]) => {{
        const __LEN: usize = $crate::hide_array!(@count $($val),+);
        static __MASK: $t = $crate::const_random!($t);

        static __ENC: [$t; __LEN] = const {
            let __orig: [$t; __LEN] = [ $( $val ),+ ];
            let mut __out = [0 as $t; __LEN];
            let mut __i = 0;
            while __i < __LEN {
                let __k = __MASK.wrapping_add((__i as $t).wrapping_mul(3));
                __out[__i] = __orig[__i] ^ __k;
                __i += 1;
            }
            __out
        };

        ::core::hint::black_box({
            let mut __out = ::core::hint::black_box(__ENC);
            let __mask = ::core::hint::black_box(__MASK);
            let mut __i = ::core::hint::black_box(0);
            while __i < ::core::hint::black_box(__LEN) {
                // SAFETY: `__out` 是本宏展开时声明的栈上 [$t; __LEN] 数组，
                // `__i` 由循环保证小于 `__LEN`，写入地址不越界，元素为 `Copy` 类型。
                unsafe {
                    *__out.as_mut_ptr().add(__i) ^= __mask.wrapping_add((__i as $t).wrapping_mul(3));
                }
                __i += 1;
            }
            __out
        })
    }};

    (@count $($val:expr),+) => {
        <[()]>::len(&[ $( $crate::hide_array!(@unit $val) ),+ ])
    };
    (@unit $val:expr) => { () };
}

/// 在编译期隐藏一个字节串字面量。
///
/// 参数必须是字节串（如 `b"/proc/self/status\0"`），返回运行时还原的
/// `[u8; N]`。掩码由 [`const_random!`] 在编译期生成并与索引绑定，明文
/// 不会直接出现在只读数据段中；运行时经 `core::hint::black_box` 逐字节还原。
///
/// # Examples
///
/// ```rust
/// use lib_unknown_hide::hide_bytes;
///
/// let hidden = hide_bytes!(b"hello");
/// assert_eq!(&hidden, b"hello");
/// ```
#[macro_export]
macro_rules! hide_bytes {
    ($lit:literal) => {{
        const __SRC: &[u8] = $lit;
        const __LEN: usize = __SRC.len();
        static __MASK: u8 = $crate::const_random!(u8) | 1;
        static __ENC: [u8; __LEN] = {
            let mut __out = [0u8; __LEN];
            let mut __i = 0usize;
            while __i < __LEN {
                __out[__i] = __SRC[__i] ^ __MASK.wrapping_add(__i as u8);
                __i += 1;
            }
            __out
        };
        ::core::hint::black_box({
            let mut __out = ::core::hint::black_box(__ENC);
            let __mask = ::core::hint::black_box(__MASK);
            let mut __i = ::core::hint::black_box(0usize);
            while __i < ::core::hint::black_box(__LEN) {
                __out[__i] ^= __mask.wrapping_add(__i as u8);
                __i += 1;
            }
            __out
        })
    }};
}

/// 声明或构造一个首次解引用时才由 [`hide_bytes!`] 解密还原的字节惰性容器。
///
/// 需要启用 `"hide-lazy"` 特性。支持两种形式：
///
/// - 表达式形式返回 `LazyLock<[u8; N]>`（通常用于 `static` 绑定，避免每次
///   调用都重新创建并解密）；
/// - `static` 声明形式直接生成 `static NAME: LazyLock<[u8; N]>`，首次访问后
///   明文会驻留于全局静态内存中。
///
/// # Examples
///
/// ```rust
/// # #[cfg(feature = "hide-lazy")]
/// # fn main() {
/// use lib_unknown_hide::hide_bytes_lazy;
///
/// lib_unknown_hide::hide_bytes_lazy!(
///     static KEYWORD = b"frida";
/// );
/// let lazy = hide_bytes_lazy!(b"hello");
/// assert_eq!(&lazy[..], b"hello");
/// assert_eq!(&KEYWORD[..], b"frida");
/// # }
/// # #[cfg(not(feature = "hide-lazy"))]
/// # fn main() {}
/// ```
#[cfg(feature = "hide-lazy")]
#[macro_export]
macro_rules! hide_bytes_lazy {
    (
        $(#[$meta:meta])*
        $vis:vis static $name:ident = $lit:literal $(;)?
    ) => {
        $(#[$meta])*
        $vis static $name: $crate::lazy::LazyLock<[u8; {
            const __SRC: &[u8] = $lit;
            __SRC.len()
        }]> = $crate::hide_bytes_lazy!($lit);
    };
    ($lit:literal) => {{
        const __SRC: &[u8] = $lit;
        const __LEN: usize = __SRC.len();
        $crate::lazy::LazyLock::<[u8; __LEN]>::new(|| $crate::hide_bytes!($lit))
    }};
}

/// 声明一个以 [`hide_array!`] 初始化、首次访问才还原的 `static LazyLock<[T; N]>`。
///
/// 需要启用 `"hide-lazy"` 特性。
#[cfg(feature = "hide-lazy")]
#[macro_export]
macro_rules! hide_array_lazy {
    (
        $(#[$meta:meta])*
        $vis:vis static $name:ident : $t:ty = [ $($val:expr),+ $(,)? ] $(;)?
    ) => {
        $(#[$meta])*
        $vis static $name: $crate::lazy::LazyLock<[$t; $crate::hide_array!(@count $($val),+)]> =
            $crate::hide_array_lazy!($t, [$($val),+]);
    };
    (
        $(#[$meta:meta])*
        $vis:vis static $name:ident : $t:ty = [] $(;)?
    ) => {
        $(#[$meta])*
        $vis static $name: $crate::lazy::LazyLock<[$t; 0]> =
            $crate::lazy::LazyLock::new(|| $crate::hide_array!($t, []));
    };
    ($t:ty, []) => {
        $crate::lazy::LazyLock::new(|| $crate::hide_array!($t, []))
    };
    ($t:ty, [$($val:expr),+ $(,)?]) => {
        $crate::lazy::LazyLock::new(|| $crate::hide_array!($t, [$($val),+]))
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn hide_array_supports_empty_and_non_empty() {
        let empty: [u64; 0] = crate::hide_array!(u64, []);
        assert_eq!(empty.len(), 0);
        let arr = crate::hide_array!(u64, [1, 2, 3, 4]);
        assert_eq!(arr, [1, 2, 3, 4]);
        let empty_i32 = crate::hide_array!(i32, []);
        assert_eq!(empty_i32, [0i32; 0]);
    }

    #[cfg(feature = "hide-lazy")]
    #[test]
    fn hide_array_lazy_supports_empty_and_non_empty() {
        let empty = crate::hide_array_lazy!(u64, []);
        assert_eq!(&empty[..], &[] as &[u64]);
        let arr = crate::hide_array_lazy!(u64, [5, 6, 7]);
        assert_eq!(&arr[..], &[5, 6, 7]);
        crate::hide_array_lazy!(
            static EMPTY_STATIC: u32 = [];
        );
        assert_eq!(EMPTY_STATIC.len(), 0);
    }

    #[test]
    fn hide_bytes_empty() {
        let hidden = hide_bytes!(b"");
        assert_eq!(hidden.len(), 0);
        assert_eq!(&hidden, b"");
    }

    #[test]
    fn hide_bytes_text_and_binary() {
        assert_eq!(&hide_bytes!(b"hello"), b"hello");
        assert_eq!(&hide_bytes!(b"a\0b\x7f\x80\xff"), b"a\0b\x7f\x80\xff");
    }

    #[test]
    fn hide_bytes_all_byte_values() {
        let hidden = hide_bytes!(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f\x40\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f\x50\x51\x52\x53\x54\x55\x56\x57\x58\x59\x5a\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f\x70\x71\x72\x73\x74\x75\x76\x77\x78\x79\x7a\x7b\x7c\x7d\x7e\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff");
        let expected: [u8; 256] = core::array::from_fn(|i| i as u8);
        assert_eq!(hidden, expected);
    }

    #[test]
    fn hide_bytes_wraps_mask_after_256_bytes() {
        let hidden = hide_bytes!(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let pattern = b"0123456789abcdef";
        let mut expected = [0u8; 304];
        for (i, byte) in expected.iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
        }
        assert_eq!(hidden, expected);
    }

    static HIDDEN: [u8; 5] = hide_bytes!(b"hello");

    #[test]
    fn hide_bytes_works_in_static_items() {
        assert_eq!(&HIDDEN, b"hello");
    }

    #[cfg(feature = "hide-lazy")]
    #[test]
    fn hide_bytes_lazy_expression_and_static_forms() {
        let lazy = crate::hide_bytes_lazy!(b"hello");
        assert_eq!(&lazy[..], b"hello");
        let empty = crate::hide_bytes_lazy!(b"");
        assert!(empty.is_empty());

        crate::hide_bytes_lazy!(
            /// 静态声明形式。
            static STATIC_BYTES = b"static-hidden";
        );
        assert_eq!(&STATIC_BYTES[..], b"static-hidden");
        let long = crate::hide_bytes_lazy!(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        assert_eq!(long.len(), 320);
        assert_eq!(&long[..16], b"0123456789abcdef");
        assert_eq!(&long[256..], &long[..64]);
    }

    #[cfg(feature = "hide-lazy")]
    #[test]
    fn hide_bytes_lazy_is_thread_safe_for_first_access() {
        crate::hide_bytes_lazy!(
            static SHARED = b"concurrent-secret";
        );
        let mut handles = std::vec::Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                for _ in 0..32 {
                    assert_eq!(&SHARED[..], b"concurrent-secret");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker");
        }
    }
}
