//! `/proc/self/maps` 解析、Android 命名匿名页与映射特征分类。
//!
//! 纯函数接受合成字节或 [`MemoryRegion`] 切片；真实读取仅在 Linux / Android
//! 目标经有界 `procfs` 读取执行，其它目标返回 `None`。

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;

use super::super::contracts::{MemoryRegion, Perms};
use super::sys;

/// `/proc/self/maps` 读取上限（字节）。
const MAPS_LIMIT: usize = 4 * 1024 * 1024;

/// `memfd:jit-cache` 的 JIT 豁免阈值：超过 8 MiB 且 rwxp 才可疑。
const JIT_CACHE_LIMIT: u64 = 8 * 1024 * 1024;

/// ByteHook / ShadowHook 的命名匿名页类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedPage {
    /// ByteHook PLT trampoline 页（`[anon:bytehook-plt-trampolines]`）。
    ByteHookPltTrampolines,
    /// ByteHook 栈页（`[anon:bytehook-stack]`）。
    ByteHookStack,
    /// ShadowHook enter 页（`[anon:shadowhook-enter]`）。
    ShadowHookEnter,
    /// ShadowHook hub trampoline 页（`[anon:shadowhook-hub-trampo]`）。
    ShadowHookHubTrampo,
    /// ShadowHook hub 栈页（`[anon:shadowhook-hub-stack]`）。
    ShadowHookHubStack,
    /// ShadowHook island 页（`[anon:shadowhook-island]`）。
    ShadowHookIsland,
}

/// 映射风险类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapsRisk {
    /// 命中已知 hook 框架命名匿名页。
    NamedPage,
    /// 路径 basename 命中已知 hook / 注入框架关键词。
    KnownFramework,
    /// 匿名（或伪匿名）映射同时可读、可写、可执行。
    AnonymousRwx,
    /// 非 JIT 豁免的 `memfd:` 映射。
    Memfd,
    /// 命中 `memfd:frida-helper` 等 Frida helper 映射。
    MemfdFridaHelper,
    /// 文件型映射带有 `(deleted)` 后缀。
    DeletedFile,
    /// `memfd:jit-cache` 为 rwxp 且大于 8 MiB。
    JitCacheAnomaly,
}

/// 解析 `/proc/self/maps` 文本为映射列表。
///
/// 空行被忽略；任何非空行畸形时整体返回 `None`（fail-closed）。路径保留为
/// 可选 UTF-8（非法 UTF-8 按 lossy 转换），并去除行尾空白。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn parse_maps(bytes: &[u8]) -> Option<Vec<MemoryRegion>> {
    let mut regions = Vec::new();
    for line in bytes.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        regions.push(parse_line(line)?);
    }
    Some(regions)
}

/// 解析单行 maps 记录。
#[lib_unknown_polymorphism::poly]
fn parse_line(line: &[u8]) -> Option<MemoryRegion> {
    let mut pos = 0usize;
    let range = next_token(line, &mut pos)?;
    let perms = next_token(line, &mut pos)?;
    let offset = next_token(line, &mut pos)?;
    let dev = next_token(line, &mut pos)?;
    let inode = next_token(line, &mut pos)?;

    let dash = range.iter().position(|&byte| byte == b'-')?;
    let start = parse_hex_usize(&range[..dash])?;
    let range_end = parse_hex_usize(&range[dash + 1..])?;
    if range_end < start {
        return None;
    }

    if perms.len() != 4 {
        return None;
    }
    let perm = |index: usize, yes: u8| match perms[index] {
        value if value == yes => Some(true),
        b'-' => Some(false),
        _ => None,
    };
    let read = perm(0, b'r')?;
    let write = perm(1, b'w')?;
    let exec = perm(2, b'x')?;
    let shared = match perms[3] {
        b's' => true,
        b'p' => false,
        _ => return None,
    };

    let offset = parse_hex_u64(offset)?;
    let colon = dev.iter().position(|&byte| byte == b':')?;
    let dev_major = parse_hex_u32(&dev[..colon])?;
    let dev_minor = parse_hex_u32(&dev[colon + 1..])?;
    let inode = parse_dec_u64(inode)?;

    while pos < line.len() && line[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let mut path_end = line.len();
    while path_end > pos && line[path_end - 1].is_ascii_whitespace() {
        path_end -= 1;
    }
    let path = if path_end > pos {
        Some(String::from_utf8_lossy(&line[pos..path_end]).into_owned())
    } else {
        None
    };

    Some(MemoryRegion {
        start,
        end: range_end,
        perms: Perms {
            read,
            write,
            exec,
            shared,
        },
        offset,
        dev_major,
        dev_minor,
        inode,
        path,
    })
}

/// 跳过空白并返回下一个空白分隔 token。
#[lib_unknown_polymorphism::poly]
fn next_token<'a>(line: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    while *pos < line.len() && line[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let start = *pos;
    while *pos < line.len() && !line[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if start == *pos {
        None
    } else {
        Some(&line[start..*pos])
    }
}

/// 解析十六进制 `usize`。
#[lib_unknown_polymorphism::poly]
fn parse_hex_usize(token: &[u8]) -> Option<usize> {
    let text = core::str::from_utf8(token).ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(text, 16).ok()
}

/// 解析十六进制 `u64`。
#[lib_unknown_polymorphism::poly]
fn parse_hex_u64(token: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(token).ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

/// 解析十六进制 `u32`。
#[lib_unknown_polymorphism::poly]
fn parse_hex_u32(token: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(token).ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

/// 解析十进制 `u64`。
#[lib_unknown_polymorphism::poly]
fn parse_dec_u64(token: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(token).ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// 根据路径识别 ByteHook / ShadowHook 命名匿名页。
///
/// 同时接受 `[anon:<name>]` 与 `[<name>]` 两种写法，仅做精确名称匹配。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn named_page_of(path: &str) -> Option<NamedPage> {
    let inner = bracket_inner(path)?;
    let names: [(NamedPage, &[u8]); 6] = [
        (
            NamedPage::ByteHookPltTrampolines,
            &hide_bytes!(b"bytehook-plt-trampolines")[..],
        ),
        (
            NamedPage::ByteHookStack,
            &hide_bytes!(b"bytehook-stack")[..],
        ),
        (
            NamedPage::ShadowHookEnter,
            &hide_bytes!(b"shadowhook-enter")[..],
        ),
        (
            NamedPage::ShadowHookHubTrampo,
            &hide_bytes!(b"shadowhook-hub-trampo")[..],
        ),
        (
            NamedPage::ShadowHookHubStack,
            &hide_bytes!(b"shadowhook-hub-stack")[..],
        ),
        (
            NamedPage::ShadowHookIsland,
            &hide_bytes!(b"shadowhook-island")[..],
        ),
    ];
    names
        .iter()
        .find_map(|&(page, name)| (inner == name).then_some(page))
}

/// 提取 `[<name>]` 或 `[anon:<name>]` 中的 `<name>` 字节。
#[lib_unknown_polymorphism::poly]
fn bracket_inner(path: &str) -> Option<&[u8]> {
    let bytes = path.trim().as_bytes();
    let prefix = hide_bytes!(b"[anon:");
    let rest = if let Some(rest) = bytes.strip_prefix(&prefix[..]) {
        rest
    } else {
        bytes.strip_prefix(b"[")?
    };
    rest.strip_suffix(b"]")
}

/// 映射列表中是否存在命名 hook 页。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn has_named_pages(regions: &[MemoryRegion]) -> bool {
    regions.iter().any(|region| {
        region
            .path
            .as_deref()
            .map(|path| named_page_of(split_deleted(path).0).is_some())
            .unwrap_or(false)
    })
}

/// 将 `(deleted)` 后缀与主体路径分开。
#[lib_unknown_polymorphism::poly]
fn split_deleted(path: &str) -> (&str, bool) {
    let suffix = hide_bytes!(b" (deleted)");
    let bytes = path.as_bytes();
    match bytes.strip_suffix(&suffix[..]) {
        Some(stripped) => {
            // 后缀均为 ASCII，切分点必然位于 UTF-8 字符边界。
            let len = stripped.len();
            (&path[..len], true)
        }
        None => (path, false),
    }
}

/// 路径是否带有 ` (deleted)` 后缀。
#[lib_unknown_polymorphism::poly]
pub(super) fn is_deleted_path(path: &str) -> bool {
    split_deleted(path).1
}

/// 路径是否等于自身可执行文件（忽略 ` (deleted)` 后缀）。
#[lib_unknown_polymorphism::poly]
fn is_own_path(path: &str, own_exe: Option<&str>) -> bool {
    let Some(own) = own_exe else {
        return false;
    };
    let (path, _) = split_deleted(path);
    let (own, _) = split_deleted(own);
    path == own
}

/// 是否具有读 + 写 + 执行权限。
#[lib_unknown_polymorphism::poly]
fn is_rwx(perms: Perms) -> bool {
    perms.read && perms.write && perms.exec
}

/// 取路径最后一段作为 basename。
#[lib_unknown_polymorphism::poly]
fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

/// 大小写不敏感的子串匹配（仅 ASCII）。
#[lib_unknown_polymorphism::poly]
fn contains_keyword(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|needle| {
        !needle.is_empty()
            && needle.len() <= haystack.len()
            && haystack
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle))
    })
}

/// basename 是否命中已知框架关键词。
#[lib_unknown_polymorphism::poly]
fn known_framework_keyword(base: &[u8]) -> bool {
    let keywords: [&[u8]; 20] = [
        &hide_bytes!(b"frida-agent")[..],
        &hide_bytes!(b"frida-gadget")[..],
        &hide_bytes!(b"frida-server")[..],
        &hide_bytes!(b"frida-inject")[..],
        &hide_bytes!(b"frida-helper")[..],
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"memfd:frida")[..],
        &hide_bytes!(b"gum-js")[..],
        &hide_bytes!(b"gadget.so")[..],
        &hide_bytes!(b"linjector")[..],
        &hide_bytes!(b"zygisk")[..],
        &hide_bytes!(b"lsposed")[..],
        &hide_bytes!(b"xposed")[..],
        &hide_bytes!(b"riru")[..],
        &hide_bytes!(b"magisk")[..],
        &hide_bytes!(b"substrate")[..],
        &hide_bytes!(b"bytehook")[..],
        &hide_bytes!(b"shadowhook")[..],
        &hide_bytes!(b"dobby")[..],
        &hide_bytes!(b"sandhook")[..],
    ];
    contains_keyword(base, &keywords) || contains_keyword(base, &[&hide_bytes!(b"xhook")[..]])
}

/// 是否为 `memfd:jit-cache` 的 basename。
#[lib_unknown_polymorphism::poly]
fn is_jit_cache(base: &[u8]) -> bool {
    let prefix = hide_bytes!(b"memfd:jit-cache");
    base.len() >= prefix.len() && base[..prefix.len()].eq_ignore_ascii_case(&prefix)
}

/// 是否为 `memfd:` 的 basename。
#[lib_unknown_polymorphism::poly]
fn is_memfd(base: &[u8]) -> bool {
    let prefix = hide_bytes!(b"memfd:");
    base.len() >= prefix.len() && base[..prefix.len()].eq_ignore_ascii_case(&prefix)
}

/// 是否为 `memfd:frida-helper` 的 basename。
#[lib_unknown_polymorphism::poly]
fn is_frida_helper(base: &[u8]) -> bool {
    let needle = hide_bytes!(b"frida-helper");
    base.len() >= needle.len()
        && base
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(&needle))
}

/// 是否命中 `[anon:dalvik-*]` JIT 豁免前缀。
#[lib_unknown_polymorphism::poly]
fn is_dalvik_anon(path: &str) -> bool {
    let prefix = hide_bytes!(b"[anon:dalvik-");
    path.as_bytes().starts_with(&prefix)
}

/// 是否为 `/dev/ashmem` 或 `/dev/zero` 伪文件映射。
#[lib_unknown_polymorphism::poly]
fn is_shared_pseudo_file(path: &str) -> bool {
    let bytes = path.as_bytes();
    let trimmed = bytes.strip_prefix(b"/").unwrap_or(bytes);
    let ashmem = hide_bytes!(b"dev/ashmem");
    let zero = hide_bytes!(b"dev/zero");
    trimmed.starts_with(&ashmem) || trimmed.starts_with(&zero)
}

/// 判定单个映射条目的风险类别。
///
/// 规则按优先级合并：
///
/// - 自身可执行文件路径（`own_exe`，忽略 `(deleted)`）不报风险；
/// - 精确命名 hook 页（见 [`named_page_of`]）；
/// - 匿名（无路径或 `[...]` / `/dev/ashmem` / `/dev/zero`）rwx 判风险；
/// - `[anon:dalvik-*]` 作为 Dalvik JIT 豁免；
/// - `memfd:jit-cache` 仅在 rwxp 且大于 8 MiB 时判风险，其余情况豁免；
/// - 其它 `memfd:` 映射判风险；`memfd:frida-helper` 单列；
/// - 仅在 basename 中匹配关键词，避免包名 / 目录名误报；
/// - 文件型 `(deleted)` 映射判风险（`/dev/ashmem`、`/dev/zero` 非执行映射除外）。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn classify_maps_region(region: &MemoryRegion, own_exe: Option<&str>) -> Option<MapsRisk> {
    let Some(path) = region.path.as_deref() else {
        return is_rwx(region.perms).then_some(MapsRisk::AnonymousRwx);
    };
    if is_own_path(path, own_exe) {
        return None;
    }
    let (stripped, deleted) = split_deleted(path);
    if named_page_of(stripped).is_some() {
        return Some(MapsRisk::NamedPage);
    }
    if is_dalvik_anon(stripped) {
        return None;
    }

    let base = basename(stripped);
    if is_memfd(base.as_bytes()) {
        if is_jit_cache(base.as_bytes()) {
            let size = region.end.saturating_sub(region.start) as u64;
            return (is_rwx(region.perms) && size > JIT_CACHE_LIMIT)
                .then_some(MapsRisk::JitCacheAnomaly);
        }
        if is_frida_helper(base.as_bytes()) {
            return Some(MapsRisk::MemfdFridaHelper);
        }
        return Some(MapsRisk::Memfd);
    }

    if known_framework_keyword(base.as_bytes()) {
        return Some(MapsRisk::KnownFramework);
    }

    let anonymous =
        stripped.is_empty() || stripped.starts_with('[') || is_shared_pseudo_file(stripped);
    if anonymous {
        return is_rwx(region.perms).then_some(MapsRisk::AnonymousRwx);
    }

    if deleted {
        return Some(MapsRisk::DeletedFile);
    }
    None
}

/// 映射列表中是否存在任一风险特征。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn has_maps_features(regions: &[MemoryRegion], own_exe: Option<&str>) -> bool {
    regions
        .iter()
        .any(|region| classify_maps_region(region, own_exe).is_some())
}

/// 一次真实 maps 读取的结果。
pub(super) struct ScannedMaps {
    /// 解析出的映射条目。
    pub(super) regions: Vec<MemoryRegion>,
    /// `/proc/self/maps` 是否完整读到 EOF。
    pub(super) complete: bool,
    /// 自身可执行文件路径（`/proc/self/exe`）。
    pub(super) own_exe: Option<String>,
}

/// 读取并解析自身 `/proc/self/maps`；仅 Linux / Android 目标执行。
#[lib_unknown_polymorphism::poly]
pub(super) fn read_self_maps() -> Option<ScannedMaps> {
    let hidden = hide_bytes!(b"/proc/self/maps\0");
    let path = CStr::from_bytes_with_nul(&hidden).ok()?;
    let read = sys::read_limited(path, MAPS_LIMIT)?;
    if read.bytes.is_empty() {
        return None;
    }
    let usable = if read.complete {
        &read.bytes[..]
    } else {
        // 截断时丢弃可能不完整的最后一行，仅解析此前完整记录。
        let last_newline = read.bytes.iter().rposition(|&byte| byte == b'\n')?;
        &read.bytes[..=last_newline]
    };
    let regions = parse_maps(usable)?;
    Some(ScannedMaps {
        regions,
        complete: read.complete,
        own_exe: sys::self_exe_path(),
    })
}

/// 在给定映射列表中查找包含 `addr` 的条目。
#[allow(dead_code)]
#[lib_unknown_polymorphism::poly]
pub(super) fn region_containing(regions: &[MemoryRegion], addr: usize) -> Option<&MemoryRegion> {
    regions
        .iter()
        .find(|region| region.start <= addr && addr < region.end)
}

/// 检查 `[addr, addr + size)` 是否落在可读映射内。
#[lib_unknown_polymorphism::poly]
pub(super) fn readable_range(regions: &[MemoryRegion], addr: usize, size: usize) -> bool {
    let Some(end) = addr.checked_add(size) else {
        return false;
    };
    regions
        .iter()
        .any(|region| region.perms.read && region.start <= addr && end <= region.end)
}

/// 检查 `[addr, addr + size)` 是否落在指定路径的映射内（可选择要求可执行）。
#[lib_unknown_polymorphism::poly]
pub(super) fn range_in_path(
    regions: &[MemoryRegion],
    path: &str,
    addr: usize,
    size: usize,
    require_exec: bool,
) -> bool {
    let Some(end) = addr.checked_add(size) else {
        return false;
    };
    regions.iter().any(|region| {
        region.path.as_deref() == Some(path)
            && (!require_exec || region.perms.exec)
            && region.start <= addr
            && end <= region.end
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn region(path: Option<&str>, perms: &str, start: usize, end: usize) -> MemoryRegion {
        MemoryRegion {
            start,
            end,
            perms: Perms {
                read: perms.as_bytes()[0] == b'r',
                write: perms.as_bytes()[1] == b'w',
                exec: perms.as_bytes()[2] == b'x',
                shared: perms.as_bytes()[3] == b's',
            },
            offset: 0,
            dev_major: 0,
            dev_minor: 0,
            inode: 0,
            path: path.map(String::from),
        }
    }

    fn maps_text(lines: &[&str]) -> String {
        let mut text = String::new();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    #[test]
    fn parse_maps_parses_standard_lines_and_paths_with_spaces() {
        let text = maps_text(&[
            "7f0000000000-7f0000001000 r-xp 00000000 fd:02 123 /data/app/libdemo.so",
            "7f0000001000-7f0000002000 rw-p 00001000 00:00 0 [anon:dalvik-main space]",
            "7f0000002000-7f0000003000 rwxp 00000000 00:00 0 /memfd:frida-helper (deleted)",
        ]);
        let regions = parse_maps(text.as_bytes()).expect("maps should parse");
        assert_eq!(regions.len(), 3);
        assert_eq!(regions[0].start, 0x7f00_0000_0000);
        assert_eq!(regions[0].end, 0x7f00_0000_1000);
        assert!(regions[0].perms.read && regions[0].perms.exec && !regions[0].perms.write);
        assert_eq!(regions[0].offset, 0);
        assert_eq!(regions[0].dev_major, 0xfd);
        assert_eq!(regions[0].dev_minor, 0x02);
        assert_eq!(regions[0].inode, 123);
        assert_eq!(regions[0].path.as_deref(), Some("/data/app/libdemo.so"));
        assert_eq!(regions[1].path.as_deref(), Some("[anon:dalvik-main space]"));
        assert_eq!(
            regions[2].path.as_deref(),
            Some("/memfd:frida-helper (deleted)")
        );
    }

    #[test]
    fn parse_maps_handles_anonymous_without_path() {
        let regions = parse_maps(b"1000-2000 rw-p 00000000 00:00 0\n").unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].path, None);
        assert_eq!(regions[0].end, 0x2000);
    }

    #[test]
    fn parse_maps_rejects_malformed_input() {
        assert!(parse_maps(b"not-a-mapping\n").is_none());
        assert!(parse_maps(b"1000-2000 rw-p\n").is_none());
        assert!(parse_maps(b"2000-1000 rw-p 0 00:00 0\n").is_none());
        assert!(parse_maps(b"1000-2000 rwq- 0 00:00 0\n").is_none());
    }

    #[test]
    fn parse_maps_empty_input_is_empty_list() {
        assert_eq!(parse_maps(b"").unwrap().len(), 0);
        assert_eq!(parse_maps(b"\n\n").unwrap().len(), 0);
    }

    #[test]
    fn named_pages_match_with_and_without_anon_prefix() {
        assert_eq!(
            named_page_of("[anon:bytehook-plt-trampolines]"),
            Some(NamedPage::ByteHookPltTrampolines)
        );
        assert_eq!(
            named_page_of("[bytehook-stack]"),
            Some(NamedPage::ByteHookStack)
        );
        assert_eq!(
            named_page_of("[anon:shadowhook-enter]"),
            Some(NamedPage::ShadowHookEnter)
        );
        assert_eq!(
            named_page_of("[shadowhook-hub-trampo]"),
            Some(NamedPage::ShadowHookHubTrampo)
        );
        assert_eq!(
            named_page_of("[anon:shadowhook-hub-stack]"),
            Some(NamedPage::ShadowHookHubStack)
        );
        assert_eq!(
            named_page_of("[anon:shadowhook-island]"),
            Some(NamedPage::ShadowHookIsland)
        );
        assert_eq!(named_page_of("[anon:dalvik-main space]"), None);
        assert_eq!(named_page_of("/data/app/libbytehook.so"), None);
    }

    #[test]
    fn named_pages_detected_in_regions() {
        let regions = vec![
            region(Some("[anon:dalvik-main space]"), "rw-p", 0x1000, 0x2000),
            region(Some("[anon:shadowhook-island]"), "r-xp", 0x2000, 0x3000),
        ];
        assert!(has_named_pages(&regions));
        let clean = vec![region(
            Some("[anon:dalvik-main space]"),
            "rw-p",
            0x1000,
            0x2000,
        )];
        assert!(!has_named_pages(&clean));
    }

    #[test]
    fn keyword_matches_only_basename_and_excludes_own_path() {
        let benign_pkg = region(
            Some("/data/app/~~abc/com.example.frida.client/lib/arm64/libapp.so"),
            "r-xp",
            0x1000,
            0x2000,
        );
        assert_eq!(classify_maps_region(&benign_pkg, None), None);

        let injected = region(
            Some("/data/local/tmp/libfrida-agent.so"),
            "r-xp",
            0x1000,
            0x2000,
        );
        assert_eq!(
            classify_maps_region(&injected, None),
            Some(MapsRisk::KnownFramework)
        );

        let own = region(Some("/data/local/tmp/frida-agent"), "r-xp", 0x1000, 0x2000);
        assert_eq!(
            classify_maps_region(&own, Some("/data/local/tmp/frida-agent")),
            None
        );
    }

    #[test]
    fn keyword_table_covers_listed_signatures() {
        for name in [
            "/data/local/tmp/liblinjector.so",
            "/data/local/tmp/libgum-js.so",
            "/data/local/tmp/libgadget.so",
            "/data/adb/modules/zygisk-x/libzygisk.so",
            "/data/adb/lsposed/libxposed.so",
            "/data/adb/riru/libmagisk.so",
            "/system/lib64/libsubstrate.so",
        ] {
            let item = region(Some(name), "r-xp", 0x1000, 0x2000);
            assert_eq!(
                classify_maps_region(&item, None),
                Some(MapsRisk::KnownFramework),
                "expected keyword match for {name}"
            );
        }
    }

    #[test]
    fn anonymous_rwx_is_risky_but_dalvik_is_exempt() {
        let anon = region(None, "rwxp", 0x1000, 0x2000);
        assert_eq!(
            classify_maps_region(&anon, None),
            Some(MapsRisk::AnonymousRwx)
        );
        let named = region(Some("[anon:unknown]"), "rwxp", 0x1000, 0x2000);
        assert_eq!(
            classify_maps_region(&named, None),
            Some(MapsRisk::AnonymousRwx)
        );
        let dalvik = region(Some("[anon:dalvik-jit-code-cache]"), "rwxp", 0x1000, 0x2000);
        assert_eq!(classify_maps_region(&dalvik, None), None);
        let rw = region(None, "rw-p", 0x1000, 0x2000);
        assert_eq!(classify_maps_region(&rw, None), None);
    }

    #[test]
    fn memfd_rules_apply_jit_exemption_and_frida_helper() {
        // jit-cache <= 8 MiB or not rwxp is exempt.
        let small = region(
            Some("/memfd:jit-cache (deleted)"),
            "rwxp",
            0x1000,
            0x1000 + 4 * 1024 * 1024,
        );
        assert_eq!(classify_maps_region(&small, None), None);

        let large_rw = region(
            Some("/memfd:jit-cache (deleted)"),
            "rw-p",
            0x1000,
            0x1000 + 16 * 1024 * 1024,
        );
        assert_eq!(classify_maps_region(&large_rw, None), None);

        let large_rwx = region(
            Some("/memfd:jit-cache (deleted)"),
            "rwxp",
            0x1000,
            0x1000 + 16 * 1024 * 1024,
        );
        assert_eq!(
            classify_maps_region(&large_rwx, None),
            Some(MapsRisk::JitCacheAnomaly)
        );

        let helper = region(
            Some("/memfd:frida-helper (deleted)"),
            "rw-p",
            0x1000,
            0x2000,
        );
        assert_eq!(
            classify_maps_region(&helper, None),
            Some(MapsRisk::MemfdFridaHelper)
        );

        let other_memfd = region(Some("/memfd:payload"), "rw-p", 0x1000, 0x2000);
        assert_eq!(
            classify_maps_region(&other_memfd, None),
            Some(MapsRisk::Memfd)
        );
    }

    #[test]
    fn deleted_file_mappings_are_risky_except_pseudo_shared_memory() {
        let deleted = region(
            Some("/data/local/tmp/libpayload.so (deleted)"),
            "r-xp",
            0x1000,
            0x2000,
        );
        assert_eq!(
            classify_maps_region(&deleted, None),
            Some(MapsRisk::DeletedFile)
        );
        let ashmem = region(Some("/dev/ashmem/foo (deleted)"), "rw-s", 0x1000, 0x2000);
        assert_eq!(classify_maps_region(&ashmem, None), None);
        let exec_ashmem = region(Some("/dev/ashmem/foo (deleted)"), "rwxs", 0x1000, 0x2000);
        assert_eq!(
            classify_maps_region(&exec_ashmem, None),
            Some(MapsRisk::AnonymousRwx)
        );
    }

    #[test]
    fn maps_features_union_detects_any_risk() {
        let clean = vec![
            region(Some("/system/lib64/libc.so"), "r-xp", 0x1000, 0x2000),
            region(Some("/data/app/.../libapp.so"), "r-xp", 0x2000, 0x3000),
            region(None, "rw-p", 0x3000, 0x4000),
        ];
        assert!(!has_maps_features(&clean, None));

        let risky = vec![
            region(Some("/system/lib64/libc.so"), "r-xp", 0x1000, 0x2000),
            region(None, "rwxp", 0x2000, 0x3000),
        ];
        assert!(has_maps_features(&risky, None));
    }
}
