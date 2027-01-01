// SPDX-License-Identifier: MPL-2.0

//! 编译期错误文本混淆原语与流式解码辅助。
//!
//! 本模块只做轻量混淆，不是安全边界：密钥与 S 盒会随二进制一起发布。

use core::{fmt, hash::Hasher, ops::Deref, str};

#[cfg(feature = "alloc")]
use alloc::string::String;

/// 共享密钥：编译期与运行期共用，仅用于混淆，不是安全边界。
const KEY: [u32; 4] = [0x9E37_79B9, 0x243F_6A88, 0xB7E1_5162, 0x6A09_E667];

const S1: [u8; 256] = [
    20, 48, 204, 124, 177, 23, 188, 218, 186, 37, 125, 161, 118, 136, 97, 246, 50, 183, 89, 66, 4,
    108, 99, 215, 71, 100, 44, 153, 113, 131, 173, 160, 241, 254, 232, 130, 6, 135, 3, 86, 15, 91,
    117, 147, 167, 13, 26, 8, 162, 80, 72, 155, 190, 182, 226, 150, 235, 238, 103, 207, 163, 67, 5,
    192, 79, 77, 243, 143, 81, 111, 132, 248, 84, 60, 174, 46, 43, 54, 73, 244, 221, 184, 21, 95,
    172, 201, 105, 85, 22, 224, 202, 0, 164, 239, 222, 47, 10, 236, 74, 165, 187, 217, 65, 116,
    145, 16, 178, 212, 14, 38, 29, 87, 119, 7, 229, 78, 154, 216, 209, 170, 214, 146, 30, 115, 52,
    253, 109, 90, 9, 249, 82, 234, 33, 142, 56, 205, 11, 251, 245, 220, 200, 102, 223, 101, 227,
    151, 106, 36, 185, 139, 92, 19, 31, 55, 68, 225, 133, 144, 137, 148, 213, 206, 104, 64, 121,
    51, 88, 140, 193, 75, 210, 28, 40, 242, 45, 122, 107, 159, 98, 94, 114, 96, 17, 128, 233, 110,
    171, 61, 112, 228, 211, 62, 196, 197, 49, 157, 34, 189, 18, 39, 12, 191, 240, 166, 59, 203,
    175, 126, 141, 138, 208, 24, 152, 32, 42, 123, 2, 176, 120, 198, 93, 199, 250, 134, 149, 69,
    127, 70, 25, 231, 237, 35, 230, 247, 194, 27, 58, 252, 41, 168, 1, 195, 156, 158, 53, 219, 129,
    255, 57, 63, 83, 76, 179, 180, 169, 181,
];

const fn inv_sbox(s: &[u8; 256]) -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut seen = [false; 256];
    let mut i = 0;
    while i < 256 {
        let v = s[i] as usize;
        assert!(!seen[v], "S1 must be a permutation of 0..=255");
        seen[v] = true;
        inv[v] = i as u8;
        i += 1;
    }
    inv
}

const S2: [u8; 256] = inv_sbox(&S1);

/// 单轮 ARX 编码：Add -> Rotate -> XOR。
#[inline]
const fn enc_byte(p: u8, s: u32) -> u8 {
    let add = s as u8;
    let rot = (s >> 8) & 7;
    let xor = (s >> 16) as u8;
    S1[(p.wrapping_add(add).rotate_left(rot) ^ xor) as usize]
}

/// 单轮 ARX 解码：XOR -> Rotate -> Sub。
#[inline]
const fn dec_byte(c: u8, s: u32) -> u8 {
    let add = s as u8;
    let rot = (s >> 8) & 7;
    let xor = (s >> 16) as u8;
    (S2[c as usize] ^ xor).rotate_right(rot).wrapping_sub(add)
}

/// 按索引编码单个字节：编码只依赖明文、下标与轮转密钥，因此各字节相互独立。
#[inline]
pub(crate) const fn enc_byte_at(p: u8, index: usize) -> u8 {
    (index as u8) ^ enc_byte(p, KEY[index % 4])
}

/// 按索引解码单个字节，是 [`enc_byte_at`] 的逆运算。
#[inline]
pub(crate) const fn dec_byte_at(c: u8, index: usize) -> u8 {
    dec_byte(c ^ (index as u8), KEY[index % 4])
}

/// 原地编码字节切片。
pub(crate) const fn enc_bytes(buf: &mut [u8]) {
    let mut i = 0usize;
    while i < buf.len() {
        buf[i] = enc_byte_at(buf[i], i);
        i += 1;
    }
}

/// 原地解码字节切片。
pub(crate) const fn dec_bytes(buf: &mut [u8]) {
    let mut i = 0usize;
    while i < buf.len() {
        buf[i] = dec_byte_at(buf[i], i);
        i += 1;
    }
}

/// 编译期将字符串字面量编码为定长密文字节数组。
///
/// `N` 必须与 `s` 的 UTF-8 字节长度相等。
///
/// # Panics
///
/// 当 `N` 与 `s` 的 UTF-8 字节长度不一致时，在常量求值阶段触发 panic。
pub const fn enc_str<const N: usize>(s: &str) -> [u8; N] {
    let bytes = s.as_bytes();
    assert!(bytes.len() == N, "encoded string length must match N");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i];
        i += 1;
    }
    enc_bytes(&mut out);
    out
}

/// 明文与密文的零分配逐字节比较。
pub(crate) fn eq_plain_and_encoded(plain: &str, enc: &[u8]) -> bool {
    let plain = plain.as_bytes();
    if plain.len() != enc.len() {
        return false;
    }
    let mut i = 0;
    while i < plain.len() {
        if plain[i] != dec_byte_at(enc[i], i) {
            return false;
        }
        i += 1;
    }
    true
}

/// 统一文本哈希帧：长度前缀 + 明文字节。所有 [`crate::ErrorMessage`] 变体共用同一帧，
/// 不依赖标准库 `str::hash` 的内部前缀自由编码细节。
pub(crate) fn hash_plain<H: Hasher>(plain: &str, state: &mut H) {
    state.write_usize(plain.len());
    state.write(plain.as_bytes());
}

/// 流式解码后按同一帧写入哈希，不分配且不受长度限制。
pub(crate) fn hash_decoded<H: Hasher>(enc: &[u8], state: &mut H) {
    state.write_usize(enc.len());
    let mut buf = [0u8; 256];
    let mut pos = 0usize;
    while pos < enc.len() {
        let n = (enc.len() - pos).min(buf.len());
        let mut i = 0;
        while i < n {
            buf[i] = dec_byte_at(enc[pos + i], pos + i);
            i += 1;
        }
        state.write(&buf[..n]);
        pos += n;
    }
}

/// 取一段字节中最长的合法 UTF-8 前缀长度。
#[cfg(not(feature = "alloc"))]
#[inline]
/// 将可能包含非法 UTF-8 的字节序列按 U+FFFD 替换解码进 `dst`，返回写入的字节数。
/// 超出容量的部分按 UTF-8 字符边界截断。
#[cfg(not(feature = "alloc"))]
fn utf8_lossy_into(src: &[u8], dst: &mut [u8; MAX_DECODED_LEN]) -> usize {
    fn floor_boundary(s: &str, max_bytes: usize) -> usize {
        let mut end = s.len().min(max_bytes);
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        end
    }

    let mut out = 0usize;
    let mut rest = src;
    while !rest.is_empty() {
        match str::from_utf8(rest) {
            Ok(valid) => {
                let take = floor_boundary(valid, dst.len() - out);
                dst[out..out + take].copy_from_slice(&valid.as_bytes()[..take]);
                out += take;
                break;
            }
            Err(err) => {
                let valid = match str::from_utf8(&rest[..err.valid_up_to()]) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let take = floor_boundary(valid, dst.len() - out);
                dst[out..out + take].copy_from_slice(&valid.as_bytes()[..take]);
                out += take;
                if take < valid.len() {
                    break;
                }
                const REPLACEMENT: [u8; 3] = [0xEF, 0xBF, 0xBD];
                if dst.len() - out < REPLACEMENT.len() {
                    break;
                }
                dst[out..out + REPLACEMENT.len()].copy_from_slice(&REPLACEMENT);
                out += REPLACEMENT.len();
                match err.error_len() {
                    Some(skip) => rest = &rest[err.valid_up_to() + skip..],
                    None => break,
                }
            }
        }
    }
    out
}

fn valid_utf8_prefix_len(bytes: &[u8]) -> usize {
    match str::from_utf8(bytes) {
        Ok(s) => s.len(),
        Err(e) => e.valid_up_to(),
    }
}

fn write_valid(valid: &str, f: &mut fmt::Formatter<'_>, debug_escape: bool) -> fmt::Result {
    if !debug_escape {
        return f.write_str(valid);
    }

    // 与 `impl Debug for str` 一致：转义双引号、反斜杠与控制字符，但不转义单引号。
    // `char::escape_debug` 会同时转义单引号，因此这里对 `'` 单独处理。
    for c in valid.chars() {
        if c == '\'' {
            f.write_str("'")?;
        } else {
            fmt::Display::fmt(&c.escape_debug(), f)?;
        }
    }
    Ok(())
}

/// 流式解码并格式化到 [`fmt::Formatter`]：零分配、无长度上限；非法 UTF-8 以 `U+FFFD`
/// 替代，`Debug` 路径使用与 `str` 一致的转义。
pub(crate) fn fmt_decoded(
    enc: &[u8],
    f: &mut fmt::Formatter<'_>,
    debug_escape: bool,
) -> fmt::Result {
    if debug_escape {
        f.write_str("\"")?;
    }

    let mut pos = 0usize;
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;
    let mut buf = [0u8; 68];

    while pos < enc.len() || carry_len > 0 {
        buf[..carry_len].copy_from_slice(&carry[..carry_len]);
        let take = (enc.len() - pos).min(64);
        let mut i = 0;
        while i < take {
            buf[carry_len + i] = dec_byte_at(enc[pos + i], pos + i);
            i += 1;
        }
        let total = carry_len + take;
        let has_more = pos + take < enc.len();
        pos += take;
        carry_len = 0;

        let mut start = 0usize;
        while start < total {
            match str::from_utf8(&buf[start..total]) {
                Ok(valid) => {
                    write_valid(valid, f, debug_escape)?;
                    start = total;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        let valid = str::from_utf8(&buf[start..start + valid_len]).unwrap_or("");
                        write_valid(valid, f, debug_escape)?;
                        start += valid_len;
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            write_valid("\u{FFFD}", f, debug_escape)?;
                            start += invalid_len;
                        }
                        None => {
                            let remaining = total - start;
                            if has_more {
                                // 末尾只是不完整的 UTF-8 前缀（最多 3 字节），留待下一轮拼接。
                                carry[..remaining].copy_from_slice(&buf[start..total]);
                                carry_len = remaining;
                            } else {
                                write_valid("\u{FFFD}", f, debug_escape)?;
                            }
                            start = total;
                        }
                    }
                }
            }
        }
    }

    if debug_escape {
        f.write_str("\"")?;
    }
    Ok(())
}

#[cfg(not(feature = "alloc"))]
const MAX_DECODED_LEN: usize = 255;

/// 解码后文本的只读视图。
///
/// - 借用自 `&str` 时零拷贝；
/// - 启用 `alloc` 时解码结果保存为完整 `String`；
/// - 未启用 `alloc` 时解码结果保存在 255 字节内联缓冲区中，超长部分按 UTF-8 字符边界截断。
#[derive(Clone)]
pub struct DecodedStr<'a>(DecodedInner<'a>);

#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // 无 alloc 时必须内联持有解码缓冲区以避免堆分配。
enum DecodedInner<'a> {
    Borrowed(&'a str),
    #[cfg(feature = "alloc")]
    Owned(String),
    #[cfg(not(feature = "alloc"))]
    Inline {
        buf: [u8; MAX_DECODED_LEN],
        len: u8,
    },
}

impl<'a> DecodedStr<'a> {
    /// 直接借用已有字符串。
    #[inline]
    pub const fn from_str(s: &'a str) -> Self {
        Self(DecodedInner::Borrowed(s))
    }

    /// 解码编码后的字节。
    ///
    /// 非法 UTF-8 统一以 `U+FFFD` 替换；未启用 `alloc` 时最多保留解码后的前 255 字节
    /// 并截断到合法 UTF-8 边界，启用 `alloc` 时返回完整解码结果。
    pub fn from_encoded(enc: &[u8]) -> Self {
        #[cfg(feature = "alloc")]
        {
            let mut bytes = alloc::vec::Vec::with_capacity(enc.len());
            bytes.extend_from_slice(enc);
            dec_bytes(&mut bytes);
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            Self(DecodedInner::Owned(text))
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut raw = [0u8; MAX_DECODED_LEN];
            let raw_len = enc.len().min(MAX_DECODED_LEN);
            raw[..raw_len].copy_from_slice(&enc[..raw_len]);
            dec_bytes(&mut raw[..raw_len]);
            let mut buf = [0u8; MAX_DECODED_LEN];
            let len = utf8_lossy_into(&raw[..raw_len], &mut buf);
            Self(DecodedInner::Inline {
                buf,
                len: len as u8,
            })
        }
    }

    /// 取得解码后的 `&str`。
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            DecodedInner::Borrowed(s) => s,
            #[cfg(feature = "alloc")]
            DecodedInner::Owned(s) => s.as_str(),
            #[cfg(not(feature = "alloc"))]
            DecodedInner::Inline { buf, len } => {
                str::from_utf8(&buf[..(*len as usize)]).unwrap_or("")
            }
        }
    }
}

impl Deref for DecodedStr<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for DecodedStr<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for DecodedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl fmt::Debug for DecodedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl PartialEq for DecodedStr<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for DecodedStr<'_> {}

impl PartialEq<str> for DecodedStr<'_> {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for DecodedStr<'_> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{collections::hash_map::DefaultHasher, format, string::ToString, vec::Vec};

    fn encode_runtime(text: &str) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        enc_bytes(&mut bytes);
        bytes
    }

    fn hash_with<F: FnOnce(&mut DefaultHasher)>(f: F) -> u64 {
        let mut hasher = DefaultHasher::new();
        f(&mut hasher);
        hasher.finish()
    }

    struct DisplayRaw<'a>(&'a [u8]);

    impl fmt::Display for DisplayRaw<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_decoded(self.0, f, false)
        }
    }

    struct DebugRaw<'a>(&'a [u8]);

    impl fmt::Debug for DebugRaw<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_decoded(self.0, f, true)
        }
    }

    #[test]
    fn s1_is_permutation() {
        let mut seen = [false; 256];
        for &value in &S1 {
            assert!(!seen[value as usize]);
            seen[value as usize] = true;
        }
    }

    #[test]
    fn byte_roundtrip() {
        for index in 0..1024usize {
            for value in 0..=255u8 {
                let encoded = enc_byte_at(value, index);
                assert_eq!(dec_byte_at(encoded, index), value);
            }
        }
    }

    #[test]
    fn buffer_roundtrip_and_known_vector() {
        let mut buf = [0u8; 300];
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(9);
        }
        let original = buf;
        enc_bytes(&mut buf);
        assert_ne!(buf, original);
        dec_bytes(&mut buf);
        assert_eq!(buf, original);

        const HELLO: [u8; 5] = enc_str::<5>("hello");
        assert_eq!(HELLO, [0xd8, 0x0a, 0x36, 0xb7, 0x70]);
        let mut decoded = HELLO;
        dec_bytes(&mut decoded);
        assert_eq!(&decoded, b"hello");

        const EMPTY: [u8; 0] = enc_str::<0>("");
        assert_eq!(EMPTY.len(), 0);
    }

    #[test]
    fn runtime_roundtrip_and_streaming() {
        text_and_encoded_matches("hello 世界 😀");
        text_and_encoded_matches("");
        text_and_encoded_matches("a".repeat(300).as_str());
        text_and_encoded_matches("quote\" slash\\ newline\n tab\t nul\0 del\u{7f} '");
    }

    fn text_and_encoded_matches(text: &str) {
        let runtime = encode_runtime(text);
        let mut decoded = runtime.clone();
        dec_bytes(&mut decoded);
        assert_eq!(&decoded, text.as_bytes());
        assert!(eq_plain_and_encoded(text, &runtime));
        assert_eq!(
            hash_with(|h| hash_plain(text, h)),
            hash_with(|h| hash_decoded(&runtime, h))
        );
        assert_eq!(DisplayRaw(&runtime).to_string(), text);
        assert_eq!(format!("{:?}", DebugRaw(&runtime)), format!("{:?}", text));
    }

    #[test]
    fn decode_view_truncation_and_content() {
        let text = "a".repeat(300);
        let enc = encode_runtime(&text);
        let view = DecodedStr::from_encoded(&enc);
        #[cfg(feature = "alloc")]
        assert_eq!(view.as_str(), text);
        #[cfg(not(feature = "alloc"))]
        assert_eq!(view.as_str().len(), 255);

        let prefix = "a".repeat(254);
        let text = format!("{prefix}你");
        let enc = encode_runtime(&text);
        let view = DecodedStr::from_encoded(&enc);
        #[cfg(feature = "alloc")]
        assert_eq!(view.as_str(), text);
        #[cfg(not(feature = "alloc"))]
        assert_eq!(view.as_str(), prefix);
    }

    #[test]
    fn streaming_handles_utf8_split_boundaries() {
        let tail = "b".repeat(160);
        for prefix_len in 0..70usize {
            let text = format!("{}{}{}", "a".repeat(prefix_len), "é你😀", tail);
            let enc = encode_runtime(&text);
            assert_eq!(DisplayRaw(&enc).to_string(), text);
            assert_eq!(format!("{:?}", DebugRaw(&enc)), format!("{:?}", text));
        }
    }

    #[test]
    fn invalid_utf8_is_replacement_without_panic() {
        let raw = [0xffu8, 0x80, 0xfe, b'a', b'b', 0xe4, 0xbd];
        let enc = encode_runtime_bytes(&raw);
        let rendered = DisplayRaw(&enc).to_string();
        assert!(rendered.contains('\u{FFFD}'));
        let _ = format!("{:?}", DebugRaw(&enc));
        let view = DecodedStr::from_encoded(&enc);
        assert_eq!(view.as_str(), "\u{FFFD}\u{FFFD}\u{FFFD}ab\u{FFFD}");
    }

    fn encode_runtime_bytes(raw: &[u8]) -> Vec<u8> {
        let mut bytes = raw.to_vec();
        enc_bytes(&mut bytes);
        bytes
    }

    #[test]
    fn decoded_str_traits() {
        let view = DecodedStr::from_str("hello");
        assert_eq!(&*view, "hello");
        assert_eq!(view.as_ref(), "hello");
        assert_eq!(view, *"hello");
        assert_eq!(view, "hello");
        assert_eq!(view.to_string(), "hello");
        assert_eq!(format!("{:?}", view), "\"hello\"");
    }
}
