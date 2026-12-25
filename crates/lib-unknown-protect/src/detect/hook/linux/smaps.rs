//! `/proc/self/smaps` 私有页检测探针。
//!
//! 解析 `/proc/self/smaps` 映射块，检查可执行映射是否存在异常私有页
//! （`Private_Dirty` / `Anonymous` 非零即 CoW 残留）或可写可执行权限异常；
//! 匿名映射、`[vdso]` 等特殊映射以及名称含 `jit` / `dalvik` 的合法 JIT
//! 映射保守跳过。
//!
//! 本文件同时提供 [`integrity`](super::integrity) 与 [`snapshot`](super::snapshot)
//! 共用的 `/proc/self/maps` 解析、有界 proc 读取与经过映射校验的只读内存访问
//! 原语；这些原语仅使用 `lib-unknown-sys` 的裸系统调用封装，不依赖其他探针模块。

#![allow(dead_code)]

use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

use super::super::contracts::Perms;

/// `/proc/self/maps` 单行解析结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MapEntry {
    /// 映射起始地址（含）。
    pub(crate) start: usize,
    /// 映射结束地址（不含）。
    pub(crate) end: usize,
    /// 映射权限。
    pub(crate) perms: Perms,
    /// 映射在文件中的起始偏移。
    pub(crate) offset: u64,
    /// 设备主编号。
    pub(crate) dev_major: u32,
    /// 设备次编号。
    pub(crate) dev_minor: u32,
    /// 映射文件 inode。
    pub(crate) inode: u64,
    /// 映射路径原始字节；匿名映射为 `None`。
    pub(crate) path: Option<Vec<u8>>,
}

impl MapEntry {
    /// 返回映射路径字节；匿名映射返回空切片。
    #[poly]
    pub(crate) fn path_bytes(&self) -> &[u8] {
        self.path.as_deref().unwrap_or(&[])
    }

    /// 判断 `[addr, addr + len)` 是否完整落在本映射内。
    #[poly]
    pub(crate) fn contains_range(&self, addr: usize, len: usize) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        addr >= self.start && end <= self.end
    }

    /// 把虚拟地址换算为本映射对应的磁盘文件偏移。
    #[poly]
    pub(crate) fn file_offset_of(&self, addr: usize) -> Option<u64> {
        if addr < self.start || addr >= self.end {
            return None;
        }
        let delta = u64::try_from(addr - self.start).ok()?;
        self.offset.checked_add(delta)
    }
}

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

/// 有界读取的结果。
#[derive(Clone, Debug)]
pub(crate) struct ProcRead {
    /// 实际读取到的字节。
    pub(crate) bytes: Vec<u8>,
    /// 是否在达到上限前读到 EOF；`false` 表示内容可能不完整。
    pub(crate) complete: bool,
}

/// `/proc/self/maps` 的有界读取上限。
const MAPS_READ_LIMIT: usize = 1024 * 1024;
/// `/proc/self/smaps` 的有界读取上限。
const SMAPS_READ_LIMIT: usize = 4 * 1024 * 1024;
/// `/proc/self/exe` 链接目标缓冲区大小。
#[cfg(any(target_os = "linux", target_os = "android"))]
const EXE_LINK_LIMIT: usize = 8192;

/// `Private_Dirty` 等七个必需字段全部出现时的位掩码。
const REQUIRED_SMAPS_FIELDS: u8 = 0x7f;

/// Linux / Android 上 `EINTR` 的稳定数值。
#[cfg(any(target_os = "linux", target_os = "android"))]
const EINTR: isize = 4;

#[cfg(any(target_os = "linux", target_os = "android"))]
use core::ffi::CStr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use lib_unknown_errors::{ErrType, Error};

/// 从 `Error` 中提取裸系统调用 errno；非系统调用错误返回 `-1`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn errno_of(error: &Error) -> isize {
    match error.err_type() {
        ErrType::SysCallRet(code) => code,
        _ => -1,
    }
}

/// 有界读取 `path` 指向的只读文件。
///
/// 使用 `O_RDONLY | O_CLOEXEC` 打开并循环读取至多 `limit` 字节，处理 `EINTR`。
/// 打开失败或尚未读到任何数据就出错时返回 `None`；返回的 [`ProcRead::complete`]
/// 仅在读到 EOF 时为 `true`，达到上限或中途读取出错时为 `false`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_proc_limited(path: &CStr, limit: usize) -> Option<ProcRead> {
    use lib_unknown_sys::os::unix::fd::{close, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_RDONLY};

    let fd = open(path, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];
    let mut complete = false;

    loop {
        if output.len() >= limit {
            break;
        }
        let want = (limit - output.len()).min(chunk.len());
        match read(fd, &mut chunk[..want]) {
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(error) if errno_of(&error) == EINTR => continue,
            Err(_) => break,
        }
    }

    let _ = close(fd);
    if output.is_empty() && !complete {
        None
    } else {
        Some(ProcRead {
            bytes: output,
            complete,
        })
    }
}

/// 去除行尾的 `\r`。
#[poly]
fn strip_cr(line: &[u8]) -> &[u8] {
    match line.split_last() {
        Some((b'\r', rest)) => rest,
        _ => line,
    }
}

/// 从 `rest` 读取下一个以 ASCII 空白分隔的 token，并前移 `rest`。
#[poly]
fn next_token<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let start = rest.iter().position(|&byte| !byte.is_ascii_whitespace())?;
    let tail = &rest[start..];
    let len = tail
        .iter()
        .position(|&byte| byte.is_ascii_whitespace())
        .unwrap_or(tail.len());
    *rest = &tail[len..];
    Some(&tail[..len])
}

/// 解析十六进制 `u64`。
#[poly]
fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            b'A'..=b'F' => u64::from(byte - b'A' + 10),
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

/// 解析十进制 `u64`。
#[poly]
fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

/// 解析 `/proc/self/maps` / `smaps` 块首行。
///
/// 格式：`start-end perms offset dev:dev inode [path]`。非法格式返回 `None`。
#[poly]
pub(crate) fn parse_map_header(line: &[u8]) -> Option<MapEntry> {
    let line = strip_cr(line);
    if line.is_empty() {
        return None;
    }
    let mut rest = line;
    let range = next_token(&mut rest)?;
    let perms = next_token(&mut rest)?;
    let offset = next_token(&mut rest)?;
    let dev = next_token(&mut rest)?;
    let inode = next_token(&mut rest)?;

    let dash = range.iter().position(|&byte| byte == b'-')?;
    let start = usize::try_from(parse_hex_u64(&range[..dash])?).ok()?;
    let end = usize::try_from(parse_hex_u64(&range[dash + 1..])?).ok()?;
    if start >= end {
        return None;
    }

    if perms.len() != 4 {
        return None;
    }
    let read = match perms[0] {
        b'r' => true,
        b'-' => false,
        _ => return None,
    };
    let write = match perms[1] {
        b'w' => true,
        b'-' => false,
        _ => return None,
    };
    let exec = match perms[2] {
        b'x' => true,
        b'-' => false,
        _ => return None,
    };
    let shared = match perms[3] {
        b's' => true,
        b'p' => false,
        _ => return None,
    };

    let offset = parse_hex_u64(offset)?;
    let colon = dev.iter().position(|&byte| byte == b':')?;
    let dev_major = u32::try_from(parse_hex_u64(&dev[..colon])?).ok()?;
    let dev_minor = u32::try_from(parse_hex_u64(&dev[colon + 1..])?).ok()?;
    let inode = parse_dec_u64(inode)?;

    let path_start = rest
        .iter()
        .position(|&byte| !byte.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let path = &rest[path_start..];
    let path = if path.is_empty() {
        None
    } else {
        Some(path.to_vec())
    };

    Some(MapEntry {
        start,
        end,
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

/// 解析完整的 `/proc/self/maps` 内容。
///
/// 空输入、任一非空行格式非法或没有有效映射时返回 `None`。
#[poly]
pub(crate) fn parse_maps(bytes: &[u8]) -> Option<Vec<MapEntry>> {
    if bytes.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for line in bytes.split(|&byte| byte == b'\n') {
        let line = strip_cr(line);
        if line.is_empty() {
            continue;
        }
        entries.push(parse_map_header(line)?);
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

/// 读取当前进程可执行文件路径（`/proc/self/exe` 的链接目标）。
///
/// 通过 `readlinkat` 读取至多 8 KiB；路径为空、超长或读取失败返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn current_exe_path() -> Option<Vec<u8>> {
    let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/exe\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let mut buf = alloc::vec![0u8; EXE_LINK_LIMIT];
    loop {
        match lib_unknown_sys::os::unix::fs::readlinkat(
            lib_unknown_sys::os::unix::abi::AT_FDCWD,
            path,
            &mut buf,
        ) {
            Ok(len) if len > 0 && len < buf.len() => {
                buf.truncate(len);
                return Some(buf);
            }
            Ok(_) => return None,
            Err(error) if errno_of(&error) == EINTR => continue,
            Err(_) => return None,
        }
    }
}

/// 读取并解析当前进程的 `/proc/self/maps`。
///
/// 读取达到上限、未完整读到 EOF 或解析失败时返回 `None`。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_self_maps() -> Option<Vec<MapEntry>> {
    let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/maps\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let outcome = read_proc_limited(path, MAPS_READ_LIMIT)?;
    if !outcome.complete {
        return None;
    }
    parse_maps(&outcome.bytes)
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
///
/// 读取前通过 `maps` 确认 `[addr, addr + out.len())` 完整落在可读映射内；
/// 映射不可读、未覆盖或地址溢出时返回 `None`。逐字节使用 volatile 读取，避免
/// 编译器缓存可能被外部修改的代码页。调用与读取之间若其他线程解除映射仍存在
/// 理论竞态，但本原语不执行写操作。
#[cfg(any(target_os = "linux", target_os = "android"))]
#[poly]
pub(crate) fn read_process_memory(addr: usize, out: &mut [u8], maps: &[MapEntry]) -> Option<()> {
    if out.is_empty() {
        return Some(());
    }
    find_readable_region(maps, addr, out.len())?;
    for (index, slot) in out.iter_mut().enumerate() {
        // SAFETY: `find_readable_region` 已确认 `[addr, addr + out.len())` 完整
        // 位于 `/proc/self/maps` 报告的可读映射内，`index < out.len()` 保证地址
        // 落在该区间；volatile 读取 1 字节无需对齐。
        *slot = unsafe { core::ptr::read_volatile(addr.wrapping_add(index) as *const u8) };
    }
    Some(())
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
///
/// 未知字段（如 `VmFlags`、`THPeligible`）直接忽略；已知字段数值或单位非法、
/// 或行缺少冒号时返回 `None`。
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
    let mut tail = rest;
    if let Some(unit) = next_token(&mut tail)
        && (unit != b"kB" || next_token(&mut tail).is_some())
    {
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
///
/// 每个映射块必须包含块首行以及 `Size`、`Rss`、`Pss`、`Shared_Clean`、
/// `Private_Clean`、`Private_Dirty`、`Anonymous` 七个字段；空输入、字段缺失、
/// 数值/格式非法或块首行畸形时返回 `None`（读取不完整或无法判定）。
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
            let map = parse_map_header(line)?;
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

/// ASCII 大小写不敏感子串匹配。
#[poly]
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 判断可执行映射路径是否属于应保守跳过的匿名 / 特殊 / 合法 JIT 映射。
#[poly]
fn benign_exec_path(path: &[u8]) -> bool {
    if path.is_empty() || path.first() == Some(&b'[') {
        return true;
    }
    let basename = match path.iter().rposition(|&byte| byte == b'/') {
        Some(index) => &path[index + 1..],
        None => path,
    };
    contains_ignore_ascii_case(basename, b"jit") || contains_ignore_ascii_case(basename, b"dalvik")
}

/// 判断单个 `smaps` 块是否属于可疑的可执行映射。
///
/// 仅评估可执行映射，并保守跳过匿名 / `[...]` 特殊映射及名称含 `jit` /
/// `dalvik` 的合法 JIT 映射。剩余映射中，可写可执行（W+X）权限异常，或文件
/// 映射带有非零 `Anonymous`（CoW 残留）即视为可疑。
///
/// `Private_Dirty` 单独非零需要额外判断：Linux 会把刚写入页缓存的文件页在私有
/// 文件映射 PTE 上短暂标记为 dirty（回写后清除）且 `Anonymous` 保持 0，刚构建
/// 的自身可执行文件即会出现该现象；因此仅当 `self_exe` 明确匹配该映射路径时
/// 忽略这种 `Private_Dirty`-only 瞬态，其他文件映射仍按 CoW 残留风险处理。
#[poly]
fn exec_region_suspicious(region: &SmapsRegion, self_exe: Option<&[u8]>) -> bool {
    if !region.map.perms.exec {
        return false;
    }
    let path = region.map.path_bytes();
    if benign_exec_path(path) {
        return false;
    }
    if region.map.perms.write {
        return true;
    }
    if region.anonymous_kb > 0 {
        return true;
    }
    if region.private_dirty_kb > 0 {
        let is_self_exe = self_exe.is_some() && region.map.path.as_deref() == self_exe;
        return !is_self_exe;
    }
    false
}

/// 判断解析出的 `smaps` 映射集合是否未发现可疑可执行映射。
///
/// `self_exe` 为当前 `/proc/self/exe` 路径（无法获取时为 `None`），仅用于过滤
/// 自身刚构建文件映射的 `Private_Dirty`-only 页缓存回写瞬态。
#[poly]
pub(crate) fn smaps_regions_are_clean(regions: &[SmapsRegion], self_exe: Option<&[u8]>) -> bool {
    !regions
        .iter()
        .any(|region| exec_region_suspicious(region, self_exe))
}

/// 检查当前进程可执行映射是否残留异常私有脏页 / CoW 或可写可执行权限。
///
/// 读取并解析 `/proc/self/smaps`：返回 `Some(token)` 时，校验令牌为 `true`
/// 表示通过（未发现可疑可执行映射），`false` 表示命中风险（文件映射的
/// `Anonymous` 非零、非自身页缓存回写瞬态的 `Private_Dirty` 非零，或非 JIT
/// 可执行映射带写权限）。`/proc/self/smaps` 读取不完整、解析失败或当前目标
/// 不是 Linux / Android 时返回 `None`（无法判定）。
///
/// 匿名映射、`[vdso]` / `[heap]` 等 `[...]` 特殊映射与名称含 `jit` / `dalvik`
/// 的合法 JIT 映射会被保守过滤，避免常规运行时误报；刚构建的自身可执行文件
/// 在页缓存回写前只有 `Private_Dirty` 非零且 `Anonymous == 0`，该瞬态同样被
/// 保守过滤（真正的 CoW 修改会同时产生 `Anonymous > 0`）。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn page_private() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let path_bytes = lib_unknown_hide::hide_bytes!(b"/proc/self/smaps\0");
        let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
        let outcome = read_proc_limited(path, SMAPS_READ_LIMIT)?;
        if !outcome.complete {
            return None;
        }
        let regions = parse_smaps(&outcome.bytes)?;
        let self_exe = current_exe_path();
        let mut ret = lib_unknown_opaque::opaque_true!();
        crate::merge_token(
            &mut ret,
            crate::step_token(smaps_regions_are_clean(&regions, self_exe.as_deref())),
        );
        Some(ret)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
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
            "7f0000000000-7f0000001000 r-xp 00001000 08:01 12345 /usr/lib/libc.so.6",
            clean_body(),
        );
        append_block(
            &mut bytes,
            "7f0000001000-7f0000004000 r--p 00000000 08:01 12345 /usr/lib/libc.so.6",
            clean_body(),
        );
        append_block(
            &mut bytes,
            "7f0000004000-7f0000005000 rw-p 00000000 00:00 0 [heap]",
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
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /usr/lib/libc.so.6",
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
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 7 /usr/lib/libdemo.so",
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
            "7f0000000000-7f0000001000 rwxp 00000000 08:01 7 /usr/lib/libdemo.so",
            clean_body(),
        );
        let regions = parse_smaps(&bytes).expect("rwx smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn legitimate_jit_and_special_mappings_are_ignored() {
        let mut bytes = Vec::new();
        let dirty =
            clean_body().replace("Anonymous:             0 kB", "Anonymous:            32 kB");
        append_block(
            &mut bytes,
            "7f0000000000-7f0000001000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            &dirty,
        );
        append_block(
            &mut bytes,
            "7f0000001000-7f0000002000 rwxp 00000000 00:00 0 [anon:jit-cache]",
            &dirty,
        );
        append_block(
            &mut bytes,
            "7f0000002000-7f0000003000 r-xp 00000000 00:00 0 /memfd:jit-cache (deleted)",
            &dirty,
        );
        append_block(
            &mut bytes,
            "7f0000003000-7f0000004000 r-xp 00000000 00:00 0 [vdso]",
            &dirty,
        );
        append_block(
            &mut bytes,
            "7f0000004000-7f0000005000 r-xp 00000000 00:00 0 [anon:benign-code]",
            &dirty,
        );
        let regions = parse_smaps(&bytes).expect("jit smaps parses");
        assert!(smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn non_executable_private_dirty_is_ignored() {
        let mut bytes = Vec::new();
        append_block(
            &mut bytes,
            "7f0000000000-7f0000001000 rw-p 00000000 08:01 9 /usr/lib/libdata.so",
            &clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:       100 kB"),
        );
        let regions = parse_smaps(&bytes).expect("rw smaps parses");
        assert!(smaps_regions_are_clean(&regions, None));
    }

    #[test]
    fn incomplete_or_malformed_smaps_returns_none() {
        let header = b"7f0000000000-7f0000001000 r-xp 00001000 08:01 12345 /usr/lib/libc.so.6\n";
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
            "7f0000000000-7f0000001000 r-xp 00001000 08:01 1 /usr/lib/libc.so.6",
            &clean_body().replace("Private_Dirty:         0 kB", "Private_Dirty:         ? kB"),
        );
        assert!(parse_smaps(&bad_value).is_none());

        let mut field_before_header = Vec::new();
        field_before_header.extend_from_slice(b"Size: 4 kB\n");
        assert!(parse_smaps(&field_before_header).is_none());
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
    fn page_private_token_verifies_when_decidable() {
        if let Some(token) = page_private() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn page_private_accepts_clean_process() {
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
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /tmp/self-exe",
            &dirty,
        );
        let regions = parse_smaps(&bytes).expect("dirty smaps parses");
        assert!(!smaps_regions_are_clean(&regions, None));
        assert!(smaps_regions_are_clean(&regions, Some(exe)));

        let mut with_anon = Vec::new();
        let anon = dirty.replace("Anonymous:             0 kB", "Anonymous:             4 kB");
        append_block(
            &mut with_anon,
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /tmp/self-exe",
            &anon,
        );
        let regions = parse_smaps(&with_anon).expect("anon smaps parses");
        assert!(!smaps_regions_are_clean(&regions, Some(exe)));
    }
}
