// SPDX-License-Identifier: MPL-2.0

//! 探针公共的无分配字节 / 宽字符串匹配与裁剪工具。

#![allow(dead_code)]

use lib_unknown_polymorphism::poly;

/// 去除字节串尾部的 NUL 与 ASCII 空白。
#[poly]
pub(crate) fn trim_trailing_nul_whitespace(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 {
        let last = bytes[end - 1];
        if last == 0 || last.is_ascii_whitespace() {
            end -= 1;
        } else {
            break;
        }
    }
    &bytes[..end]
}

/// 精确匹配字段值；空字段不匹配。
#[poly]
pub(crate) fn equals(field: &[u8], expected: &[u8]) -> bool {
    !field.is_empty() && field == expected
}

/// 忽略 ASCII 大小写精确匹配字段值；空字段不匹配。
#[poly]
pub(crate) fn equals_ignore_ascii_case(field: &[u8], expected: &[u8]) -> bool {
    !field.is_empty() && field.eq_ignore_ascii_case(expected)
}

/// 判断字段是否以指定前缀开头；空字段或空前缀不匹配。
#[poly]
pub(crate) fn starts_with(field: &[u8], prefix: &[u8]) -> bool {
    !field.is_empty() && !prefix.is_empty() && field.starts_with(prefix)
}

/// 忽略 ASCII 大小写判断字段是否以指定前缀开头；空字段或空前缀不匹配。
#[poly]
pub(crate) fn starts_with_ignore_ascii_case(field: &[u8], prefix: &[u8]) -> bool {
    !field.is_empty()
        && !prefix.is_empty()
        && field.len() >= prefix.len()
        && field[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// 判断字段是否包含指定字节串；空字段或空模式不匹配。
#[poly]
pub(crate) fn contains(field: &[u8], needle: &[u8]) -> bool {
    !field.is_empty()
        && !needle.is_empty()
        && field.windows(needle.len()).any(|window| window == needle)
}

/// 忽略 ASCII 大小写判断字段是否包含指定字节串；空字段或空模式不匹配。
#[poly]
pub(crate) fn contains_ignore_ascii_case(field: &[u8], needle: &[u8]) -> bool {
    !field.is_empty()
        && !needle.is_empty()
        && field
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 判断宽字符串与 ASCII 期望值完全相等（忽略 ASCII 大小写）。
#[cfg(windows)]
#[poly]
pub(crate) fn wide_eq_ascii_ignore_case(text: &[u16], expected: &[u8]) -> bool {
    if text.len() != expected.len() {
        return false;
    }
    let mut index = 0usize;
    while index < text.len() {
        let unit = text[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&expected[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断宽字符串是否以 ASCII 前缀开头（忽略 ASCII 大小写）。
///
/// 空前缀、长度不足、前缀范围内包含非 ASCII 单元或字符不匹配时返回 `false`。
#[cfg(windows)]
#[poly]
pub(crate) fn wide_starts_with_ascii_ignore_case(text: &[u16], prefix: &[u8]) -> bool {
    if prefix.is_empty() || text.len() < prefix.len() {
        return false;
    }
    let mut index = 0usize;
    while index < prefix.len() {
        let unit = text[index];
        if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&prefix[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// 判断 UTF-16 文本是否包含 ASCII 字节串（忽略 ASCII 大小写）。
#[cfg(windows)]
#[poly]
pub(crate) fn wide_contains_ascii_ignore_case(text: &[u16], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > text.len() {
        return false;
    }
    let last_start = text.len() - needle.len();
    let mut start = 0usize;
    while start <= last_start {
        let mut index = 0usize;
        let mut matched = true;
        while index < needle.len() {
            let unit = text[start + index];
            if unit > 0x7f || !(unit as u8).eq_ignore_ascii_case(&needle[index]) {
                matched = false;
                break;
            }
            index += 1;
        }
        if matched {
            return true;
        }
        start += 1;
    }
    false
}
