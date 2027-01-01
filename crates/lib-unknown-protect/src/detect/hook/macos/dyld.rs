// SPDX-License-Identifier: MPL-2.0

//! dyld 镜像路径过滤（纯字节逻辑）。
//!
//! 枚举由 macOS 侧通过 `_dyld_image_count` / `_dyld_get_image_header` /
//! `_dyld_get_image_name` 完成；本模块只负责对路径做保守的关键词 / 位置匹配。
//! 命令行 `DYLD_INSERT_LIBRARIES` 环境变量由 `detect::dbg::env` 负责，此处不重复。
//!
//! 误报边界：关键词按整个路径做 ASCII 大小写不敏感子串匹配，非绝对路径直接
//! 视为异常；临时目录前缀（`/tmp/`、`/private/tmp/`、`/var/tmp/`、
//! `/private/var/tmp/`、`/dev/fd/`）内的已加载镜像一律视为可疑。未知名称或
//! 其它可疑位置的注入库可能漏报；加载在本应用自定义目录中的合法第三方库
//! 可能命中关键词而误报。

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

/// 读取镜像路径时允许的最大字节数（不含结尾 NUL）。
pub const MAX_IMAGE_PATH_LEN: usize = 4096;
/// `_dyld_image_count()` 返回值上限；超过视为异常 / 无法安全判定。
pub const MAX_IMAGE_COUNT: u32 = 8192;

/// 去掉路径尾部的 NUL 字节。
#[must_use]
#[poly]
fn trim_trailing_nul(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 0 && path[end - 1] == 0 {
        end -= 1;
    }
    &path[..end]
}

/// 判断 `haystack` 是否包含 `needle`（ASCII 大小写不敏感）。
#[must_use]
#[poly]
fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 判断已加载镜像路径是否可疑。
///
/// 规则（按顺序）：
///
/// - 去除尾部 NUL 后为空：`false`（空路径由调用方视为无法判定）；
/// - 非绝对路径（不以 `/` 开头）：`true`；
/// - 命中临时 / 文件描述符路径前缀：`true`；
/// - 路径包含已知 hook / 注入框架关键词（`frida`、`gadget`、`dobby`、
///   `substrate`、`substitute`、`cycript`、`libhooker`、`ellekit`、`tweak`、
///   `inject`、`memfd`、`shadowhook`、`bytehook`），大小写不敏感：`true`；
/// - 其它：`false`。
#[must_use]
#[poly]
pub fn is_suspicious_image_path(path: &[u8]) -> bool {
    let path = trim_trailing_nul(path);
    if path.is_empty() {
        return false;
    }
    if path.first() != Some(&b'/') {
        return true;
    }

    let prefixes: [&[u8]; 5] = [
        &hide_bytes!(b"/tmp/")[..],
        &hide_bytes!(b"/private/tmp/")[..],
        &hide_bytes!(b"/var/tmp/")[..],
        &hide_bytes!(b"/private/var/tmp/")[..],
        &hide_bytes!(b"/dev/fd/")[..],
    ];
    if prefixes.iter().any(|prefix| path.starts_with(prefix)) {
        return true;
    }

    let keywords: [&[u8]; 13] = [
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"gadget")[..],
        &hide_bytes!(b"dobby")[..],
        &hide_bytes!(b"substrate")[..],
        &hide_bytes!(b"substitute")[..],
        &hide_bytes!(b"cycript")[..],
        &hide_bytes!(b"libhooker")[..],
        &hide_bytes!(b"ellekit")[..],
        &hide_bytes!(b"tweak")[..],
        &hide_bytes!(b"inject")[..],
        &hide_bytes!(b"memfd")[..],
        &hide_bytes!(b"shadowhook")[..],
        &hide_bytes!(b"bytehook")[..],
    ];
    keywords
        .iter()
        .any(|keyword| contains_ascii_case_insensitive(path, keyword))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_system_and_app_frameworks() {
        assert!(!is_suspicious_image_path(
            b"/usr/lib/system/libsystem_c.dylib"
        ));
        assert!(!is_suspicious_image_path(b"/usr/lib/libSystem.B.dylib"));
        assert!(!is_suspicious_image_path(b"/usr/lib/dyld"));
        assert!(!is_suspicious_image_path(
            b"/Applications/Example.app/Contents/Frameworks/Example.framework/Versions/A/Example"
        ));
        assert!(!is_suspicious_image_path(
            b"/Users/alice/Library/Developer/Xcode/DerivedData/App/Build/Products/Debug/App"
        ));
    }

    #[test]
    fn flags_temp_and_dev_fd_paths() {
        assert!(is_suspicious_image_path(b"/tmp/payload.dylib"));
        assert!(is_suspicious_image_path(b"/private/tmp/payload.dylib"));
        assert!(is_suspicious_image_path(b"/var/tmp/payload.dylib"));
        assert!(is_suspicious_image_path(b"/private/var/tmp/payload.dylib"));
        assert!(is_suspicious_image_path(b"/dev/fd/7"));
        assert!(is_suspicious_image_path(b"/tmp/payload.dylib\0"));
        // `/ntmp/` 不是 `/tmp/` 前缀，不应误报。
        assert!(!is_suspicious_image_path(b"/usr/lib/ntmp/libfoo.dylib"));
    }

    #[test]
    fn flags_hook_keywords_case_insensitively() {
        assert!(is_suspicious_image_path(b"/usr/lib/libfrida-agent.dylib"));
        assert!(is_suspicious_image_path(
            b"/Library/Frameworks/FridaGadget.dylib"
        ));
        assert!(is_suspicious_image_path(b"/usr/local/lib/libgadget.dylib"));
        assert!(is_suspicious_image_path(b"/usr/lib/libDobby.dylib"));
        assert!(is_suspicious_image_path(
            b"/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
        ));
        assert!(is_suspicious_image_path(b"/usr/lib/libsubstitute.dylib"));
        assert!(is_suspicious_image_path(b"/usr/lib/libcycript.dylib"));
        assert!(is_suspicious_image_path(b"/usr/lib/libhooker.dylib"));
        assert!(is_suspicious_image_path(b"/usr/lib/ellekit.dylib"));
        assert!(is_suspicious_image_path(
            b"/Library/MobileSubstrate/DynamicLibraries/foo.dylib"
        ));
        assert!(is_suspicious_image_path(b"/usr/lib/libinject.dylib"));
        assert!(is_suspicious_image_path(b"/private/tmp/../memfd:payload"));
        assert!(is_suspicious_image_path(b"/usr/lib/libshadowhook.dylib"));
        assert!(is_suspicious_image_path(b"/usr/lib/libbytehook.dylib"));
        assert!(is_suspicious_image_path(b"relative/payload.dylib"));
        assert!(is_suspicious_image_path(b"@rpath/libfoo.dylib"));
    }

    #[test]
    fn empty_path_is_not_classified_as_suspicious() {
        assert!(!is_suspicious_image_path(b""));
        assert!(!is_suspicious_image_path(b"\0\0"));
    }

    #[test]
    fn trims_trailing_nul_and_matches_case() {
        assert_eq!(trim_trailing_nul(b"abc\0\0"), b"abc");
        assert_eq!(trim_trailing_nul(b"\0\0"), b"");
        assert!(contains_ascii_case_insensitive(b"libFRIDA.dylib", b"frida"));
        assert!(!contains_ascii_case_insensitive(b"libfrida", b"gadget"));
        assert!(!contains_ascii_case_insensitive(b"abc", b""));
    }
}
