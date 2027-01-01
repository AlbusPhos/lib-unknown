// SPDX-License-Identifier: MPL-2.0

//! Linux smaps 私有页探针与共享的 maps / 内存读取辅助。

#![allow(dead_code)]

use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_polymorphism::poly;

pub(crate) use super::super::unix::maps_parser::MapEntry;
use super::super::unix::maps_parser::{next_token, parse_dec_u64, parse_map_line, strip_cr};

/// `/proc/self/smaps` 单个映射块的解析结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SmapsRegion {
    /// 块首行（maps 格式）的解析结果。
    pub(crate) map: MapEntry,
    /// `Size` 字段（kB）。
    pub(crate) size_kb: u64,
    /// `Rss` 字段（kB）。
    pub(crate) rss_kb: u64,
    /// `Pss` 字段（kB）。
    pub(crate) pss_kb: u64,
    /// `Shared_Clean` 字段（kB）。
    pub(crate) shared_clean_kb: u64,
    /// `Shared_Dirty` 字段（kB）。
    pub(crate) shared_dirty_kb: u64,
    /// `Private_Clean` 字段（kB）。
    pub(crate) private_clean_kb: u64,
    /// `Private_Dirty` 字段（kB）。
    pub(crate) private_dirty_kb: u64,
    /// `Anonymous` 字段（kB）。
    pub(crate) anonymous_kb: u64,
}

/// `/proc/self/maps` 的有界读取上限。
const MAPS_READ_LIMIT: usize = 1024 * 1024;
/// `/proc/self/smaps` 的有界读取上限。
const SMAPS_READ_LIMIT: usize = 4 * 1024 * 1024;
/// `Private_Dirty` 等七个必需字段全部出现时的位掩码。
const REQUIRED_SMAPS_FIELDS: u8 = 0x7f;

/// 解析完整的 `/proc/self/maps` 内容。
///
/// 空输入、任一非空行格式非法或没有有效映射时返回 `None`。
#[poly]
pub(crate) fn parse_maps(bytes: &[u8]) -> Option<Vec<MapEntry>> {
    if bytes.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for raw_line in bytes.split(|&byte| byte == b'\n') {
        let line = strip_cr(raw_line);
        if line.is_empty() {
            continue;
        }
        entries.push(parse_map_line(line, false)?);
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

/// 读取并解析当前进程的 `/proc/self/maps`。
///
/// 读取达到上限、未完整读到 EOF 或解析失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_self_maps() -> Option<Vec<MapEntry>> {
    let bytes = crate::detect::unix_procfs::read_self_maps_bytes(MAPS_READ_LIMIT)?;
    parse_maps(&bytes)
}

/// 查找完整包含 `[addr, addr + len)` 且可读的映射。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn find_readable_region(
    maps: &[MapEntry],
    addr: usize,
    len: usize,
) -> Option<&MapEntry> {
    maps.iter()
        .find(|entry| entry.perms.read && entry.contains_range(addr, len))
}

/// 从已校验可读的映射区间读取 `out.len()` 字节。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_process_memory(addr: usize, out: &mut [u8], maps: &[MapEntry]) -> Option<()> {
    if out.is_empty() {
        return Some(());
    }
    find_readable_region(maps, addr, out.len())?;
    crate::detect::unix_procfs::read_self_mem(addr, out)
}

/// 使用已打开的 `/proc/self/mem` 句柄读取映射内内存。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_process_memory_with(
    mem: &crate::detect::unix_procfs::ProcMem,
    addr: usize,
    out: &mut [u8],
    maps: &[MapEntry],
) -> Option<()> {
    if out.is_empty() {
        return Some(());
    }
    find_readable_region(maps, addr, out.len())?;
    mem.read_at(addr, out)
}

/// `smaps` 需要解析的字段种类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SmapsField {
    Size,
    Rss,
    Pss,
    SharedClean,
    SharedDirty,
    PrivateClean,
    PrivateDirty,
    Anonymous,
}

impl SmapsField {
    /// 按字段名精确匹配已知字段；未知字段返回 `None`。
    #[poly]
    fn from_key(key: &[u8]) -> Option<Self> {
        match key {
            b"Size" => Some(Self::Size),
            b"Rss" => Some(Self::Rss),
            b"Pss" => Some(Self::Pss),
            b"Shared_Clean" => Some(Self::SharedClean),
            b"Shared_Dirty" => Some(Self::SharedDirty),
            b"Private_Clean" => Some(Self::PrivateClean),
            b"Private_Dirty" => Some(Self::PrivateDirty),
            b"Anonymous" => Some(Self::Anonymous),
            _ => None,
        }
    }
}

/// 解析并写入 `smaps` 字段行，同时更新必需字段位掩码。
#[poly]
fn parse_smaps_field(line: &[u8], region: &mut SmapsRegion, fields: &mut u8) -> Option<()> {
    let colon = line.iter().position(|&byte| byte == b':')?;
    let key_start = line[..colon]
        .iter()
        .position(|&byte| !byte.is_ascii_whitespace())
        .unwrap_or(colon);
    let key_end = line[..colon]
        .iter()
        .rposition(|&byte| !byte.is_ascii_whitespace())
        .map_or(key_start, |index| index + 1);
    let key = &line[key_start..key_end];
    let Some(field) = SmapsField::from_key(key) else {
        return Some(());
    };

    let mut rest = &line[colon + 1..];
    let number = parse_dec_u64(next_token(&mut rest)?)?;
    let unit = next_token(&mut rest)?;
    if unit != b"kB" || next_token(&mut rest).is_some() {
        return None;
    }

    match field {
        SmapsField::Size => {
            region.size_kb = number;
            *fields |= 1 << 0;
        }
        SmapsField::Rss => {
            region.rss_kb = number;
            *fields |= 1 << 1;
        }
        SmapsField::Pss => {
            region.pss_kb = number;
            *fields |= 1 << 2;
        }
        SmapsField::SharedClean => {
            region.shared_clean_kb = number;
            *fields |= 1 << 3;
        }
        SmapsField::SharedDirty => {
            region.shared_dirty_kb = number;
        }
        SmapsField::PrivateClean => {
            region.private_clean_kb = number;
            *fields |= 1 << 4;
        }
        SmapsField::PrivateDirty => {
            region.private_dirty_kb = number;
            *fields |= 1 << 5;
        }
        SmapsField::Anonymous => {
            region.anonymous_kb = number;
            *fields |= 1 << 6;
        }
    }
    Some(())
}

/// 解析完整的 `/proc/self/smaps` 内容。
#[poly]
pub(crate) fn parse_smaps(bytes: &[u8]) -> Option<Vec<SmapsRegion>> {
    if bytes.is_empty() {
        return None;
    }
    let mut regions = Vec::new();
    let mut current: Option<(SmapsRegion, u8)> = None;

    for raw_line in bytes.split(|&byte| byte == b'\n') {
        let line = strip_cr(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut probe = line;
        let first = next_token(&mut probe)?;
        if first.contains(&b'-') {
            if let Some((region, fields)) = current.take() {
                if fields != REQUIRED_SMAPS_FIELDS {
                    return None;
                }
                regions.push(region);
            }
            let map = parse_map_line(line, false)?;
            current = Some((
                SmapsRegion {
                    map,
                    size_kb: 0,
                    rss_kb: 0,
                    pss_kb: 0,
                    shared_clean_kb: 0,
                    shared_dirty_kb: 0,
                    private_clean_kb: 0,
                    private_dirty_kb: 0,
                    anonymous_kb: 0,
                },
                0,
            ));
        } else {
            let (region, fields) = current.as_mut()?;
            parse_smaps_field(line, region, fields)?;
        }
    }

    if let Some((region, fields)) = current {
        if fields != REQUIRED_SMAPS_FIELDS {
            return None;
        }
        regions.push(region);
    }
    if regions.is_empty() {
        None
    } else {
        Some(regions)
    }
}

/// 自身可执行文件的映射身份（用于按 dev/inode 绑定 self_exe 豁免）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct SelfExeIdentity {
    path: Vec<u8>,
    dev_major: u32,
    dev_minor: u32,
    inode: u64,
}

/// 从已解析的 smaps 条目中确定 `self_exe` 路径对应的唯一映射身份。
///
/// 同一路径出现多个不同 (dev, inode) 时视为歧义，不提供豁免。
#[poly]
fn self_exe_identity(regions: &[SmapsRegion], self_exe: Option<&[u8]>) -> Option<SelfExeIdentity> {
    let path = self_exe?;
    let mut found: Option<SelfExeIdentity> = None;
    for region in regions {
        if region.map.path.as_deref() != Some(path) {
            continue;
        }
        let candidate = SelfExeIdentity {
            path: path.to_vec(),
            dev_major: region.map.dev_major,
            dev_minor: region.map.dev_minor,
            inode: region.map.inode,
        };
        match &found {
            None => found = Some(candidate),
            Some(existing) if existing == &candidate => {}
            Some(_) => return None,
        }
    }
    found
}

/// 判断映射路径是否为精确的合法 JIT / ART 名单成员。
#[poly]
fn is_exact_jit_path(path: &[u8]) -> bool {
    let stripped = path.strip_suffix(b" (deleted)").unwrap_or(path);
    let normalized = stripped.strip_prefix(b"/").unwrap_or(stripped);
    normalized == b"memfd:jit-cache"
        || path == b"[anon:dalvik-jit-code-cache]"
        || path == b"[anon:dalvik-zygote-jit-code-cache]"
}

/// 判断单个 `smaps` 块是否属于可疑的可执行映射。
#[poly]
fn exec_region_suspicious(region: &SmapsRegion, self_exe: Option<&SelfExeIdentity>) -> bool {
    if !region.map.perms.exec {
        return false;
    }
    let path = region.map.path_bytes();
    if region.map.perms.write {
        return true;
    }
    let exact_jit = is_exact_jit_path(path);
    let special_kernel_page = matches!(path, b"[vdso]" | b"[vsyscall]");
    if region.anonymous_kb > 0 {
        if exact_jit || special_kernel_page {
            return false;
        }
        return true;
    }
    if region.private_dirty_kb > 0 {
        if exact_jit || special_kernel_page {
            return false;
        }
        let is_self_exe = self_exe.is_some_and(|identity| {
            region.map.path.as_deref() == Some(identity.path.as_slice())
                && region.map.dev_major == identity.dev_major
                && region.map.dev_minor == identity.dev_minor
                && region.map.inode == identity.inode
        });
        return !is_self_exe;
    }
    false
}

/// 判断解析出的 `smaps` 映射集合是否未发现可疑可执行映射。
#[poly]
pub(crate) fn smaps_regions_are_clean(regions: &[SmapsRegion], self_exe: Option<&[u8]>) -> bool {
    let identity = self_exe_identity(regions, self_exe);
    !regions
        .iter()
        .any(|region| exec_region_suspicious(region, identity.as_ref()))
}

/// 检查可执行映射是否残留私有脏页 / CoW 或具有可写可执行权限。
#[poly]
pub fn page_private() -> Option<u64> {
    let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/smaps\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let Some(outcome) = crate::detect::unix_procfs::read_limited(path, SMAPS_READ_LIMIT) else {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    };
    if !outcome.is_complete() {
        return Some(crate::step_token(false, crate::scores::TRUNCATED_SCORE));
    }
    let Some(regions) = parse_smaps(&outcome.bytes) else {
        return Some(crate::step_token(false, crate::scores::FAIL_CLOSED_SCORE));
    };
    let self_exe = crate::detect::unix_procfs::read_self_exe();
    Some(crate::step_token(
        smaps_regions_are_clean(&regions, self_exe.as_deref()),
        crate::scores::HOOK_LINUX_SMAPS_PAGE_PRIVATE,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    fn append_block(out: &mut Vec<u8>, header: &str, body: &str) {
        out.extend_from_slice(header.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(body.as_bytes());
    }

    fn clean_body() -> &'static str {
        "Size:                  4 kB\n\
         KernelPageSize:        4 kB\n\
         MMUPageSize:           4 kB\n\
         Rss:                   4 kB\n\
         Pss:                   4 kB\n\
         Shared_Clean:          0 kB\n\
         Shared_Dirty:          0 kB\n\
         Private_Clean:         4 kB\n\
         Private_Dirty:         0 kB\n\
         Referenced:            4 kB\n\
         Anonymous:             0 kB\n\
         VmFlags: rd ex mr mw me\n"
    }

    #[test]
    fn parse_clean_smaps_and_accept() {
        let mut bytes = Vec::new();
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00001000 08:01 12345 /usr/lib/libc.so.6",
            clean_body(),
        );
        append_block(
            &mut bytes,
            "70001000-70004000 r--p 00000000 08:01 12345 /usr/lib/libc.so.6",
            clean_body(),
        );
        append_block(
            &mut bytes,
            "70004000-70005000 rw-p 00000000 00:00 0 [heap]",
            clean_body(),
        );

        let regions = parse_smaps(&bytes).expect("clean smaps parses");
        assert_eq!(regions.len(), 3);
        assert_eq!(regions[0].size_kb, 4);
        assert_eq!(regions[0].private_clean_kb, 4);
        assert_eq!(regions[0].private_dirty_kb, 0);
        assert_eq!(
            regions[0].map.path.as_deref(),
            Some(&b"/usr/lib/libc.so.6"[..])
        );
        assert!(smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn private_dirty_exec_is_suspicious() {
        let mut bytes = Vec::new();
        let dirty =
            clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         4 kB");
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00000000 08:01 1 /usr/lib/libc.so.6",
            &dirty,
        );
        let regions = parse_smaps(&bytes).expect("dirty smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn anonymous_exec_pages_are_suspicious() {
        let mut bytes = Vec::new();
        let anon =
            clean_body().replace("Anonymous:             0 kB", "Anonymous:             4 kB");
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00000000 08:01 7 /usr/lib/libdemo.so",
            &anon,
        );
        let regions = parse_smaps(&bytes).expect("anonymous smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn writable_executable_file_mapping_is_suspicious() {
        let mut bytes = Vec::new();
        append_block(
            &mut bytes,
            "70000000-70001000 rwxp 00000000 08:01 7 /usr/lib/libdemo.so",
            clean_body(),
        );
        let regions = parse_smaps(&bytes).expect("rwx smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn exact_jit_and_special_mappings_are_ignored_but_broad_names_are_not() {
        let mut bytes = Vec::new();
        let dirty =
            clean_body().replace("Anonymous:             0 kB", "Anonymous:            32 kB");
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            &dirty,
        );
        append_block(
            &mut bytes,
            "70002000-70003000 r-xp 00000000 00:00 0 /memfd:jit-cache (deleted)",
            &dirty,
        );
        append_block(
            &mut bytes,
            "70003000-70004000 r-xp 00000000 00:00 0 [vdso]",
            &dirty,
        );
        let regions = parse_smaps(&bytes).expect("jit smaps parses");
        assert!(smaps_regions_are_clean(&regions, None));

        for header in [
            "70001000-70002000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            "70002000-70002500 r-xp 00000000 00:00 0 [anon:jit-cache]",
            "70003000-70004000 r-xp 00000000 00:00 0 /anon:benign-code]",
            "70004000-70005000 r-xp 00000000 00:00 0 /tmp/libfoo-jit.so",
            "70005000-70006000 rwxp 00000000 08:01 1 /tmp/libfoo.so",
        ] {
            let mut one = Vec::new();
            append_block(&mut one, header, &dirty);
            let regions = parse_smaps(&one).expect("smaps parses");
            assert!(
                !smaps_regions_are_clean(&regions, None),
                "expected suspicious mapping: {header}"
            );
        }
    }

    #[test]
    fn non_executable_private_dirty_is_ignored() {
        let mut bytes = Vec::new();
        append_block(
            &mut bytes,
            "70000000-70001000 rw-p 00000000 08:01 9 /usr/lib/libdata.so",
            &clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:       100 kB"),
        );
        let regions = parse_smaps(&bytes).expect("rw smaps parses");
        assert!(smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn incomplete_or_malformed_smaps_returns_none() {
        let header = b"70000000-70001000 r-xp 00001000 08:01 12345 /usr/lib/libc.so.6\n";
        let mut without_pd = Vec::new();
        without_pd.extend_from_slice(header);
        for line in clean_body().lines() {
            if line.starts_with("Private_Dirty:") {
                continue;
            }
            without_pd.extend_from_slice(line.as_bytes());
            without_pd.push(b'\n');
        }
        assert!(parse_smaps(&without_pd).is_none());

        let truncated = "Size: 4 kB\n";
        assert!(parse_smaps(truncated.as_bytes()).is_none());
        assert!(parse_smaps(b"").is_none());
        assert!(parse_smaps(b"garbage\n").is_none());
        assert!(parse_smaps(b"not-a-header r-xp\n").is_none());

        let mut bad_value = Vec::new();
        append_block(
            &mut bad_value,
            "70000000-70001000 r-xp 00001000 08:01 1 /usr/lib/libc.so.6",
            &clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         ? kB"),
        );
        assert!(parse_smaps(&bad_value).is_none());

        let mut field_before_header = Vec::new();
        field_before_header.extend_from_slice(b"Size: 4 kB\n");
        assert!(parse_smaps(&field_before_header).is_none());

        let mut missing_unit = Vec::new();
        append_block(
            &mut missing_unit,
            "70000000-70001000 r-xp 00001000 08:01 1 /usr/lib/libc.so.6",
            &clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         0"),
        );
        assert!(parse_smaps(&missing_unit).is_none());
    }

    #[test]
    fn parse_maps_handles_anonymous_and_deleted_paths() {
        let maps = b"7f00-7f10 r-xp 00001000 08:01 1 /usr/lib/libc.so.6\n\
                     7f10-7f20 rw-p 00000000 00:00 0 \n\
                     7f20-7f30 r-xp 00000000 00:00 0 /tmp/libx.so (deleted)\n";
        let entries = parse_maps(maps).expect("maps parse");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].path.as_deref(), Some(&b"/usr/lib/libc.so.6"[..]));
        assert!(entries[1].path.is_none());
        assert_eq!(
            entries[2].path.as_deref(),
            Some(&b"/tmp/libx.so (deleted)"[..])
        );
        assert_eq!(entries[0].file_offset_of(0x7f00 + 0x8), Some(0x1008));
        assert_eq!(entries[0].file_offset_of(0x7f00), Some(0x1000));
        assert_eq!(entries[0].file_offset_of(0x7f10), None);
        assert!(entries[0].contains_range(0x7f00, 0x10));
        assert!(!entries[0].contains_range(0x7f0f, 0x2));
    }

    #[test]
    fn fixture_smaps_cover_clean_and_anomalous_pages() {
        let clean = parse_smaps(include_bytes!("../../../../tests/fixtures/smaps_clean.txt"))
            .expect("clean smaps fixture parses");
        assert_eq!(clean.len(), 2);
        assert!(smaps_regions_are_clean(&clean, None));

        let anomalous = parse_smaps(include_bytes!(
            "../../../../tests/fixtures/smaps_anomalous.txt"
        ))
        .expect("anomalous smaps fixture parses");
        assert_eq!(anomalous.len(), 1);
        assert!(!smaps_regions_are_clean(&anomalous, None));
    }

    #[test]
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_page_private_token_verifies() {
        if let Some(token) = page_private() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    // [SMOKE] 仅验证当前主机可判定且未误报，不代表检出能力；真实判定由 examples/report.rs 人工对比。
    fn smoke_host_page_private_clean_process() {
        let token = page_private().expect("smaps probe should be decidable");
        assert!(verify(token).unwrap().0, "clean process should pass");
    }

    #[test]
    fn self_exe_private_dirty_only_is_tolerated() {
        let mut bytes = Vec::new();
        let dirty =
            clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         4 kB");
        let exe = b"/tmp/self-exe".as_slice();
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00000000 08:01 1 /tmp/self-exe",
            &dirty,
        );
        let regions = parse_smaps(&bytes).expect("dirty smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
        assert!(smaps_regions_are_clean(&regions, Some(exe)));

        let mut with_anon = Vec::new();
        let anon = dirty.replace("Anonymous:             0 kB", "Anonymous:             4 kB");
        append_block(
            &mut with_anon,
            "70000000-70001000 r-xp 00000000 08:01 1 /tmp/self-exe",
            &anon,
        );
        let regions = parse_smaps(&with_anon).expect("anon smaps parses");
        assert!(!smaps_regions_are_clean(&regions, Some(exe)));
    }

    #[test]
    fn ambiguous_self_exe_dev_inode_disables_exemption() {
        let dirty =
            clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         4 kB");
        let mut bytes = Vec::new();
        append_block(
            &mut bytes,
            "70000000-70001000 r-xp 00000000 08:01 1 /tmp/self-exe",
            &dirty,
        );
        append_block(
            &mut bytes,
            "70001000-70002000 r-xp 00000000 08:02 2 /tmp/self-exe",
            clean_body(),
        );
        let regions = parse_smaps(&bytes).expect("ambiguous smaps parses");
        assert!(!smaps_regions_are_clean(&regions, Some(b"/tmp/self-exe")));
    }
}
