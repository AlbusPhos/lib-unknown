// SPDX-License-Identifier: MPL-2.0

//! GNU 扩展哈希与 SysV 哈希的名称散列函数。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

/// 计算 GNU hash 使用的 `djb2` 变体散列值。
///
/// 该算法与 GNU 链接器生成 `.gnu.hash` 时使用的算法一致，只对名称的原始字节计算，
/// 不包含结尾的 `NUL`。
#[poly(inline = 0.5)]
pub(crate) fn gnu(name: &[u8]) -> u32 {
    let mut hash: u32 = 5381;
    for &byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(byte));
    }
    hash
}

/// 计算 SysV `DT_HASH` 使用的散列值。
///
/// 该算法与 `elf_hash(3)` 一致，只对名称的原始字节计算，不包含结尾的 `NUL`。
#[poly(inline = 0.5)]
pub(crate) fn sysv(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for &byte in name {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::{gnu, sysv};

    /// 校验 GNU hash 与 `ld` 对常见符号名的结果一致。
    #[test]
    fn gnu_matches_reference() {
        assert_eq!(gnu(b""), 5381);
        assert_eq!(gnu(b"a"), 5381 * 33 + 97);
        assert_ne!(gnu(b"getpid"), gnu(b"getpix"));
    }

    /// 校验 SysV hash 与 `elf_hash(3)` 的已知结果一致。
    #[test]
    fn sysv_matches_reference() {
        assert_eq!(sysv(b""), 0);
        assert_eq!(sysv(b"a"), 0x61);
        assert_ne!(sysv(b"malloc"), sysv(b"mallox"));
    }

    /// 两个散列函数都必须在不同名称上产生差异，避免退化为常量。
    #[test]
    fn distinct_names_differ() {
        for (left, right) in [
            (&b"open"[..], &b"close"[..]),
            (&b"memcpy"[..], &b"memmove"[..]),
            (&b"__libc_start_main"[..], &b"__libc_start_maiN"[..]),
        ] {
            assert_ne!(gnu(left), gnu(right));
            assert_ne!(sysv(left), sysv(right));
        }
    }
}
