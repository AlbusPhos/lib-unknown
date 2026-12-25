//! `/proc/self/maps` 解析与映射异常探针。

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;
use lib_unknown_lock::Mutex;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{MemoryRegion, Perms, RegionKind};
use super::procfs::read_limited;

/// 读取 `/proc/self/maps` 时允许的最大字节数。
const MAPS_LIMIT: usize = 512 * 1024;

/// `memfd:jit-cache` 仅在私有 rwxp 映射且大小严格超过该阈值时才判为可疑。
const JIT_CACHE_SUSPICIOUS_BYTES: usize = 8 * 1024 * 1024;

/// 启动模块基线（可执行文件映射路径，已排序去重）。
static MODULE_BASELINE: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// 解析 `/proc/self/maps` 内容，忽略无法识别的畸形行。
///
/// 每行格式为 `start-end perms offset dev_major:dev_minor inode [path]`：
/// 起始/结束地址与 offset、设备号按十六进制解析，inode 按十进制解析；路径从
/// inode 后的第一个空格之后原样保留（允许包含空格、` (deleted)`、`memfd:`、
/// `[anon:...]` 等），无路径的匿名映射 `path` 为 `None`。非法/非 UTF-8 路径
/// 以有损 UTF-8 转换保存。
#[poly]
pub(crate) fn parse_maps(bytes: &[u8]) -> Vec<MemoryRegion> {
    let mut regions = Vec::new();
    for line in bytes.split(|&byte| byte == b'\n') {
        if let Some(region) = parse_maps_line(line) {
            regions.push(region);
        }
    }
    regions
}

/// 解析单行 `/proc/self/maps`；格式非法返回 `None`。
#[poly]
fn parse_maps_line(line: &[u8]) -> Option<MemoryRegion> {
    let (range, rest) = split_once_byte(line, b' ')?;
    let (start_text, end_text) = split_once_byte(range, b'-')?;
    let start = parse_hex_usize(start_text)?;
    let end = parse_hex_usize(end_text)?;
    if start >= end {
        return None;
    }

    let (perms_text, rest) = split_once_byte(rest, b' ')?;
    let perms = parse_perms(perms_text)?;

    let (offset_text, rest) = split_once_byte(rest, b' ')?;
    let offset = parse_hex_u64(offset_text)?;

    let (dev_text, rest) = split_once_byte(rest, b' ')?;
    let (dev_major, dev_minor) = parse_device(dev_text)?;

    let (inode_text, path_text) = match split_once_byte(rest, b' ') {
        Some((inode, path)) => (inode, Some(path)),
        None => (rest, None),
    };
    let inode = parse_dec_u64(inode_text)?;
    let path = match path_text {
        Some(raw) if !raw.is_empty() => Some(String::from_utf8_lossy(raw).into_owned()),
        _ => None,
    };

    Some(MemoryRegion {
        start,
        end,
        perms,
        offset,
        dev_major,
        dev_minor,
        inode,
        path,
    })
}

/// 按首次出现的 `delimiter` 切分；找不到时返回 `None`。
#[poly]
fn split_once_byte(input: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let index = input.iter().position(|&byte| byte == delimiter)?;
    Some((&input[..index], &input[index + 1..]))
}

/// 单个十六进制 ASCII 字符转数值。
#[poly]
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 解析非空十六进制字节串为 `u64`（严格拒绝空串、符号位与溢出）。
#[poly]
fn parse_hex_u64(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in text {
        let digit = u64::from(hex_digit(byte)?);
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

/// 解析非空十六进制字节串为 `usize`。
#[poly]
fn parse_hex_usize(text: &[u8]) -> Option<usize> {
    usize::try_from(parse_hex_u64(text)?).ok()
}

/// 解析非空十进制字节串为 `u64`。
#[poly]
fn parse_dec_u64(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in text {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

/// 解析 `major:minor` 十六进制设备号。
#[poly]
fn parse_device(text: &[u8]) -> Option<(u32, u32)> {
    let (major, minor) = split_once_byte(text, b':')?;
    let major = u32::try_from(parse_hex_u64(major)?).ok()?;
    let minor = u32::try_from(parse_hex_u64(minor)?).ok()?;
    Some((major, minor))
}

/// 解析 `rwxp` / `rwxs` 形式的 4 字符权限字段。
#[poly]
fn parse_perms(text: &[u8]) -> Option<Perms> {
    if text.len() != 4 {
        return None;
    }
    let read = match text[0] {
        b'r' => true,
        b'-' => false,
        _ => return None,
    };
    let write = match text[1] {
        b'w' => true,
        b'-' => false,
        _ => return None,
    };
    let exec = match text[2] {
        b'x' => true,
        b'-' => false,
        _ => return None,
    };
    let shared = match text[3] {
        b's' => true,
        b'p' => false,
        _ => return None,
    };
    Some(Perms {
        read,
        write,
        exec,
        shared,
    })
}

/// 读取并解析当前进程的 `/proc/self/maps`。
///
/// 读取必须完整（不超过 512 KiB 上限且读到 EOF）并解析出至少一个有效区域，
/// 否则返回 `None`（无法判定）；非 Unix 或缺少 sys 支持的目标同样返回 `None`。
#[poly]
pub(crate) fn read_self_maps() -> Option<Vec<MemoryRegion>> {
    let path_bytes = hide_bytes!(b"/proc/self/maps\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let (bytes, complete) = read_limited(path, MAPS_LIMIT)?;
    if !complete {
        return None;
    }
    let regions = parse_maps(&bytes);
    if regions.is_empty() {
        None
    } else {
        Some(regions)
    }
}

/// 查找包含 `addr` 的映射区域（`start <= addr < end`）。
#[poly]
pub(crate) fn region_of(regions: &[MemoryRegion], addr: usize) -> Option<&MemoryRegion> {
    regions
        .iter()
        .find(|region| addr >= region.start && addr < region.end)
}

/// 去掉路径末尾的 ` (deleted)` 标记。
#[poly]
fn strip_deleted_suffix(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

/// 归一化特殊映射路径：去掉 ` (deleted)` 后缀与可选的 `/` 前缀，用于识别
/// 以 `/` 或无 `/` 形式出现的 `memfd:`。
#[poly]
fn normalized_named_path(path: &str) -> &str {
    let path = strip_deleted_suffix(path);
    path.strip_prefix('/').unwrap_or(path)
}

/// 路径是否带 ` (deleted)` 后缀。
#[poly]
fn is_deleted_path(path: &str) -> bool {
    path.ends_with(" (deleted)")
}

/// 路径是否为 `memfd:` 映射（兼容 `/memfd:` 与 ` (deleted)` 后缀）。
#[poly]
fn is_memfd_path(path: Option<&str>) -> bool {
    match path {
        Some(path) => normalized_named_path(path).starts_with("memfd:"),
        None => false,
    }
}

/// 路径是否为 `memfd:jit-cache`（JIT 代码缓存）。
#[poly]
fn is_memfd_jit_cache(path: &str) -> bool {
    normalized_named_path(path) == "memfd:jit-cache"
}

/// 路径是否为 Android Dalvik / ART 的 JIT 匿名映射。
#[poly]
fn is_dalvik_jit_path(path: &str) -> bool {
    strip_deleted_suffix(path).starts_with("[anon:dalvik-")
}

/// 路径是否代表匿名映射：无路径、`[...]` 特殊页、`anon_inode:`、`/dev/zero`
/// 或 Android ashmem。
#[poly]
fn is_anonymous_path(path: Option<&str>) -> bool {
    let Some(path) = path else {
        return true;
    };
    let path = strip_deleted_suffix(path);
    path.is_empty()
        || path.starts_with('[')
        || path.starts_with("anon_inode:")
        || path == "/dev/zero"
        || path.starts_with("/dev/ashmem")
}

/// 提取路径 basename：先去掉 ` (deleted)` 后缀，再取最后一个 `/` 之后的部分。
///
/// 仅匹配 basename 可避免 `/home/frida_user/app` 等目录名中的关键字误报；
/// 对 `memfd:...`、`[anon:...]` 等无 `/` 的特殊名称保留完整候选串。
#[poly]
fn map_basename(path: &str) -> &str {
    let path = strip_deleted_suffix(path);
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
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

/// 路径 basename 是否命中注入 / hook 框架关键词。
#[poly]
fn has_injection_keyword(path: &str) -> bool {
    let basename = map_basename(path);
    if basename.is_empty() {
        return false;
    }
    let candidate = basename.as_bytes();
    let keywords: [&[u8]; 21] = [
        &hide_bytes!(b"frida-agent")[..],
        &hide_bytes!(b"frida-gadget")[..],
        &hide_bytes!(b"frida-server")[..],
        &hide_bytes!(b"frida-inject")[..],
        &hide_bytes!(b"frida-helper")[..],
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"linjector")[..],
        &hide_bytes!(b"memfd:frida")[..],
        &hide_bytes!(b"gum-js")[..],
        &hide_bytes!(b"gadget.so")[..],
        &hide_bytes!(b"xposed")[..],
        &hide_bytes!(b"lsposed")[..],
        &hide_bytes!(b"edxposed")[..],
        &hide_bytes!(b"magisk")[..],
        &hide_bytes!(b"riru")[..],
        &hide_bytes!(b"zygisk")[..],
        &hide_bytes!(b"sandhook")[..],
        &hide_bytes!(b"xhook")[..],
        &hide_bytes!(b"substrate")[..],
        &hide_bytes!(b"qemu")[..],
        &hide_bytes!(b"valgrind")[..],
    ];
    keywords
        .iter()
        .any(|keyword| contains_ignore_ascii_case(candidate, keyword))
}

/// 路径是否命中 Android 已知 hook 框架的命名匿名页 / 命名映射。
#[poly]
fn has_android_named_page(path: &str) -> bool {
    let candidate = strip_deleted_suffix(path).as_bytes();
    let names: [&[u8]; 6] = [
        &hide_bytes!(b"bytehook-plt-trampolines")[..],
        &hide_bytes!(b"bytehook-stack")[..],
        &hide_bytes!(b"shadowhook-enter")[..],
        &hide_bytes!(b"shadowhook-hub-trampo")[..],
        &hide_bytes!(b"shadowhook-hub-stack")[..],
        &hide_bytes!(b"shadowhook-island")[..],
    ];
    names
        .iter()
        .any(|name| contains_ignore_ascii_case(candidate, name))
}

/// 区域字节大小（按 maps 行的 start/end 计算，饱和减法避免异常数据溢出）。
#[poly]
fn region_size(region: &MemoryRegion) -> usize {
    region.end.saturating_sub(region.start)
}

/// 可执行 `memfd` 映射是否可疑。
///
/// - `memfd:jit-cache` 仅在私有 `rwxp` 且大小严格超过 8 MiB 时可疑；非可执行、
///   非私有或不超过阈值的 `jit-cache` 视为 JIT 缓存豁免；
/// - 其它 `memfd:` 映射带执行权限即视为可疑（例如注入器创建的可执行匿名文件）。
#[poly]
fn is_executable_memfd_suspicious(region: &MemoryRegion) -> bool {
    let Some(path) = region.path.as_deref() else {
        return false;
    };
    if !is_memfd_path(Some(path)) {
        return false;
    }
    if is_memfd_jit_cache(path) {
        return region.perms.read
            && region.perms.write
            && region.perms.exec
            && !region.perms.shared
            && region_size(region) > JIT_CACHE_SUSPICIOUS_BYTES;
    }
    region.perms.exec
}

/// 单个映射是否命中高置信度可疑条件。
///
/// 覆盖：basename 注入关键词、Android 已知 hook 命名页、可疑可执行 `memfd`
/// （含 JIT 豁免）以及带执行权限的 `(deleted)` 文件映射。普通匿名 `rwxp`
/// 映射不在此函数中单独定罪，由 [`is_anonymous_rwx_mapping`] 作为独立信号报告。
#[poly]
fn suspicious_mapping(region: &MemoryRegion) -> bool {
    let Some(path) = region.path.as_deref() else {
        return false;
    };
    if has_injection_keyword(path) || has_android_named_page(path) {
        return true;
    }
    if is_memfd_path(Some(path)) {
        return is_executable_memfd_suspicious(region);
    }
    is_deleted_path(path) && region.perms.exec
}

/// 是否为非 JIT 豁免的匿名私有 `rwxp` 映射（独立低置信度信号）。
///
/// 排除无读权限/非私有映射与 `[anon:dalvik-*]` JIT 区域；`memfd:` 不算匿名，
/// 由 [`is_executable_memfd_suspicious`] 单独判断。
#[poly]
fn is_anonymous_rwx_mapping(region: &MemoryRegion) -> bool {
    if region.perms.shared || !region.perms.read || !region.perms.write || !region.perms.exec {
        return false;
    }
    if let Some(path) = region.path.as_deref()
        && is_dalvik_jit_path(path)
    {
        return false;
    }
    is_anonymous_path(region.path.as_deref())
}

/// 映射集合中是否存在高置信度可疑映射。
#[poly]
pub(crate) fn regions_have_suspicious_mapping(regions: &[MemoryRegion]) -> bool {
    regions.iter().any(suspicious_mapping)
}

/// 映射集合中是否存在非 JIT 豁免的匿名私有 `rwxp` 映射。
#[poly]
pub(crate) fn regions_have_anonymous_rwx(regions: &[MemoryRegion]) -> bool {
    regions.iter().any(is_anonymous_rwx_mapping)
}

/// 根据权限与路径归类映射区域。
///
/// 规则按顺序判断：
/// 1. `memfd:` 映射（含 `/memfd:` 与 `(deleted)` 后缀）归为 `Memfd`，优先于
///    `Deleted`（Linux 的 memfd 映射通常自带 ` (deleted)` 后缀）；
/// 2. 带 ` (deleted)` 后缀的文件映射归为 `Deleted`；
/// 3. 有执行权限但不可读的非常规权限归为 `Unknown`；
/// 4. 匿名映射：私有 rwxp 归为 `PrivateRwx`，私有 r-xp 归为 `PrivateRx`，其余
///    归为 `Anonymous`；
/// 5. 文件映射：不可执行归为 `NonExecutable`；可写可执行且私有归为
///    `PrivateRwx`；共享可写可执行归为 `OtherFileImage`；
/// 6. 只读可执行文件映射：basename 具有 `.so` / `.so.<ver>` / `.dylib` /
///    `.dll` 后缀时归为 `ModuleImage`，其它可执行文件（如主程序或未知文件）归为
///    `OtherFileImage`；
/// 7. 地址不在任何映射中归为 `Unmapped`。
#[poly]
pub(crate) fn classify_region(regions: &[MemoryRegion], addr: usize) -> RegionKind {
    let Some(region) = region_of(regions, addr) else {
        return RegionKind::Unmapped;
    };
    let path = region.path.as_deref();
    if is_memfd_path(path) {
        return RegionKind::Memfd;
    }
    if let Some(path) = path
        && is_deleted_path(path)
    {
        return RegionKind::Deleted;
    }
    if region.perms.exec && !region.perms.read {
        return RegionKind::Unknown;
    }
    if is_anonymous_path(path) {
        if region.perms.exec && region.perms.write && !region.perms.shared {
            return RegionKind::PrivateRwx;
        }
        if region.perms.exec && !region.perms.write && !region.perms.shared {
            return RegionKind::PrivateRx;
        }
        return RegionKind::Anonymous;
    }
    if !region.perms.exec {
        return RegionKind::NonExecutable;
    }
    if region.perms.write {
        if !region.perms.shared {
            return RegionKind::PrivateRwx;
        }
        return RegionKind::OtherFileImage;
    }
    if is_module_image_name(path.unwrap_or_default()) {
        RegionKind::ModuleImage
    } else {
        RegionKind::OtherFileImage
    }
}

/// basename 是否具有共享库 / 模块镜像后缀。
#[poly]
fn is_module_image_name(path: &str) -> bool {
    let name = map_basename(path).as_bytes();
    name.ends_with(b".so")
        || name.windows(4).any(|window| window == b".so.")
        || name.ends_with(b".dylib")
        || name.ends_with(b".dll")
}

/// 扫描当前 `/proc/self/maps` 的高置信度可疑映射。
///
/// 检查范围：映射文件 basename 命中 Frida / Xposed / Magisk / Riru / Zygisk /
/// SandHook / xHook / Substrate / QEMU / Valgrind 等关键词、Android 已知
/// ByteHook / ShadowHook 命名页、可疑可执行 `memfd`（`memfd:jit-cache` 仅在
/// 私有 rwxp 且大于 8 MiB 时命中）及带执行权限的 `(deleted)` 文件映射。
///
/// 返回 `Some(token)`：校验为 `true` 表示未发现可疑映射（通过），`false` 表示
/// 命中风险。普通匿名 `rwxp` 映射不单独定罪（JIT 引擎常见），请使用
/// [`anonymous_rwx()`] 作为独立信号；目录名中的关键词（如
/// `/home/frida_user/app`）不会误报，因为仅匹配 basename。
///
/// 读取 `/proc/self/maps` 失败、未读到完整内容（超过 512 KiB 上限）或未解析出
/// 有效映射时返回 `None`（无法判定），不会返回通过令牌。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn maps() -> Option<u64> {
    let regions = read_self_maps()?;
    let suspicious = regions_have_suspicious_mapping(&regions);
    Some(crate::step_token(!suspicious))
}

/// [`maps()`] 的显式扫描语义别名，行为与误报边界完全相同。
///
/// 返回 `Some(token)`：`true` 表示通过，`false` 表示命中可疑映射；读取不完整、
/// 超过 512 KiB 上限或无法解析时返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn maps_suspicious() -> Option<u64> {
    maps()
}

/// 匿名私有 `rwxp` 映射独立信号探针。
///
/// 返回 `Some(token)`：`true` 表示未发现（通过），`false` 表示存在至少一个
/// 非 JIT 豁免的匿名私有 `rwxp` 映射。排除 `[anon:dalvik-*]` JIT 区域；该
/// 信号误报率高于 [`maps()`]，JIT 引擎、部分运行时也会产生匿名可写可执行页，
/// 调用方不应将其单独作为唯一定罪依据。
///
/// 读取不完整、超过 512 KiB 上限或无法解析 `/proc/self/maps` 时返回 `None`
/// （无法判定），不会返回通过令牌。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn anonymous_rwx() -> Option<u64> {
    let regions = read_self_maps()?;
    let found = regions_have_anonymous_rwx(&regions);
    Some(crate::step_token(!found))
}

/// 从映射集合提取模块路径（可执行、非匿名、非 `memfd:` 的文件映射）。
///
/// 返回按字典序排序并去重的路径列表；路径保留 ` (deleted)` 后缀，使被替换或
/// 删除后重新映射的文件表现为新模块。
#[poly]
pub(crate) fn capture_modules(regions: &[MemoryRegion]) -> Vec<String> {
    let mut modules = Vec::new();
    for region in regions {
        if !region.perms.exec {
            continue;
        }
        let Some(path) = region.path.as_deref() else {
            continue;
        };
        if is_memfd_path(Some(path)) || is_anonymous_path(Some(path)) {
            continue;
        }
        modules.push(String::from(path));
    }
    modules.sort();
    modules.dedup();
    modules
}

/// 计算 `current` 中不在 `baseline` 白名单内的模块路径（`current - baseline`）。
///
/// 返回结果按字典序排序并去重，不修改输入；`baseline` 中已存在但 `current`
/// 中消失的模块不算意外（库被卸载是正常行为）。
#[poly]
pub(crate) fn unexpected_modules(baseline: &[String], current: &[String]) -> Vec<String> {
    let mut found: Vec<String> = current
        .iter()
        .filter(|path| !baseline.iter().any(|known| known == *path))
        .cloned()
        .collect();
    found.sort();
    found.dedup();
    found
}

/// 判断模块路径是否为常见兼容残留库（`librt` / `libpthread` / `libm` / `libdl`）。
///
/// 按 basename 匹配原名（如 `librt.so.1`）或带版本连字符的名称（如
/// `libpthread-2.31.so`），不会把 `libmagic.so` 之类误判为 `libm`。
#[poly]
pub(crate) fn is_legacy_residual_lib(path: &str) -> bool {
    let name = map_basename(path).as_bytes();
    let prefixes: [&[u8]; 4] = [
        &hide_bytes!(b"librt")[..],
        &hide_bytes!(b"libpthread")[..],
        &hide_bytes!(b"libm")[..],
        &hide_bytes!(b"libdl")[..],
    ];
    for prefix in prefixes {
        if let Some(rest) = name.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with(b".") || rest.starts_with(b"-"))
        {
            return true;
        }
    }
    false
}

/// 返回 `modules` 中命中兼容残留库名称的路径（排序去重）。
#[poly]
pub(crate) fn residual_legacy_libs(modules: &[String]) -> Vec<String> {
    let mut found: Vec<String> = modules
        .iter()
        .filter(|path| is_legacy_residual_lib(path))
        .cloned()
        .collect();
    found.sort();
    found.dedup();
    found
}

/// 启动模块基线 / 意外库差集探针。
///
/// 首次成功读取 `/proc/self/maps` 时，将当前可执行文件映射的模块路径保存为
/// 基线白名单，并返回 `None`（此时尚无基线可供比较，无法判定）；之后每次调用
/// 比较当前模块集合与基线：
///
/// - 返回 `Some(token)`：校验为 `true` 表示当前模块均在基线白名单内（通过），
///   `false` 表示出现基线外的新模块（包括基线中不存在、后续加载或残留的
///   `librt`、`libpthread`、`libm`、`libdl` 等兼容库映射）；
/// - 返回 `None`：`/proc/self/maps` 读取失败/不完整（超过 512 KiB 上限）、
///   未解析出有效映射、目标平台不支持、或基线状态锁正被并发调用占用。返回
///   `None` 时不会修改已有基线，也不会返回通过令牌。
///
/// 基线仅包含可执行的非匿名、非 `memfd:` 文件映射路径；路径保留
/// ` (deleted)` 后缀，因此文件被删除/替换后会作为新路径触发差集。基线在进程
/// 生命周期内只建立一次，进程 fork 后的子进程继承已建立的内存状态；若子进程
/// 首次调用则各自建立基线。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn unexpected_libs() -> Option<u64> {
    let current = capture_modules(&read_self_maps()?);
    let mut guard = MODULE_BASELINE.try_lock()?;
    if guard.is_none() {
        *guard = Some(current);
        return None;
    }
    let baseline = guard.as_ref()?;
    let unexpected = unexpected_modules(baseline, &current);
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(unexpected.is_empty()));
    Some(ret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    fn parse_one(line: &str) -> MemoryRegion {
        let mut regions = parse_maps(line.as_bytes());
        assert_eq!(regions.len(), 1, "expected one region from {line:?}");
        regions.remove(0)
    }

    fn region_with(perms: &str, path: Option<&str>) -> MemoryRegion {
        let path_part = path.map_or(String::new(), |path| alloc::format!(" {path}"));
        let line = alloc::format!("7f0000000000-7f0000001000 {perms} 00000000 00:01 42{path_part}");
        parse_one(&line)
    }

    #[test]
    fn parse_maps_parses_fields_paths_and_anonymous_lines() {
        let text = b"00400000-00401000 r-xp 00000000 08:01 1234 /usr/bin/app\n\
                     00600000-00601000 rw-p 00001000 08:01 1235\n\
                     7f0000000000-7f0000001000 r--p 00000000 08:01 1236 /tmp/my app/libdata.so\n\
                     7f0000001000-7f0000002000 r-xp 00000000 08:01 1237 /tmp/libfrida-agent.so (deleted)\n\
                     7f0000002000-7f0000003000 rwxp 00000000 00:00 0 \n";
        let regions = parse_maps(text);
        assert_eq!(regions.len(), 5);

        assert_eq!(regions[0].start, 0x0040_0000);
        assert_eq!(regions[0].end, 0x0040_1000);
        assert!(regions[0].perms.read && regions[0].perms.exec);
        assert!(!regions[0].perms.write && !regions[0].perms.shared);
        assert_eq!(regions[0].offset, 0);
        assert_eq!((regions[0].dev_major, regions[0].dev_minor), (8, 1));
        assert_eq!(regions[0].inode, 1234);
        assert_eq!(regions[0].path.as_deref(), Some("/usr/bin/app"));

        assert_eq!(regions[1].offset, 0x1000);
        assert_eq!(regions[1].path, None);
        assert_eq!(regions[2].path.as_deref(), Some("/tmp/my app/libdata.so"));
        assert_eq!(
            regions[3].path.as_deref(),
            Some("/tmp/libfrida-agent.so (deleted)")
        );
        assert_eq!(regions[4].path, None);
        assert_eq!(regions[4].inode, 0);
    }

    #[test]
    fn parse_maps_skips_malformed_lines() {
        let text = b"bad line\n\
                     00400000-00401000 rwxq 00000000 08:01 1 /x\n\
                     zzzzzzzz-00401000 r-xp 00000000 08:01 1 /x\n\
                     00400000-00400000 r-xp 00000000 08:01 1 /x\n\
                     00400000-00401000 r-xp 00000000 0801 1 /x\n\
                     00400000-00401000 r-xp 00000000 08:01 abc /x\n\
                     \n\
                     00400000-00401000 r--p 00000000 08:01 2 /ok.so\n\
                     00401000-00402000 rw-p 00000000 00:00 0 [heap]\n";
        let regions = parse_maps(text);
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].path.as_deref(), Some("/ok.so"));
        assert_eq!(regions[1].path.as_deref(), Some("[heap]"));
    }

    #[test]
    fn parse_maps_handles_long_paths_and_non_utf8() {
        let long_path = alloc::format!("/tmp/{}", "a".repeat(70_000));
        let text = alloc::format!(
            "00400000-00401000 r-xp 00000000 08:01 1 {long_path}\n\
             00401000-00402000 rw-p 00000000 08:01 2 /tmp/\u{fffd}bad\n"
        );
        let regions = parse_maps(text.as_bytes());
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].path.as_deref(), Some(long_path.as_str()));

        let mut invalid = b"00400000-00401000 r-xp 00000000 08:01 1 /tmp/".to_vec();
        invalid.push(0xff);
        invalid.extend_from_slice(b"bad\n");
        let regions = parse_maps(&invalid);
        assert_eq!(regions.len(), 1);
        assert!(regions[0].path.as_deref().unwrap().ends_with("bad"));
    }

    #[test]
    fn keywords_match_basename_not_directories() {
        assert!(has_injection_keyword("/data/local/tmp/libfrida-agent.so"));
        assert!(has_injection_keyword("/tmp/my app/libfrida-gadget.so"));
        assert!(has_injection_keyword("/x/memfd:frida-agent (deleted)"));
        assert!(!has_injection_keyword("/home/frida_user/app/libnormal.so"));
        assert!(!has_injection_keyword("/tmp/qemu-tools/app"));
        assert!(!has_injection_keyword("/usr/lib/libnormal.so"));

        let keywords = [
            "/x/frida-server",
            "/x/frida-inject",
            "/x/linjector.so",
            "/x/libgum-js.so",
            "/x/gadget.so",
            "/x/libxposed.so",
            "/x/liblsposed.so",
            "/x/libedxposed.so",
            "/x/magisk.so",
            "/x/libriru.so",
            "/x/zygisk.so",
            "/x/libsandhook.so",
            "/x/libxhook.so",
            "/x/libsubstrate.so",
            "/x/qemu-x86_64",
            "/x/valgrind",
        ];
        for path in keywords {
            assert!(
                has_injection_keyword(path),
                "expected keyword match: {path}"
            );
        }

        let directory_regions = parse_maps(
            b"7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /home/frida_user/app/libnormal.so\n",
        );
        assert!(!regions_have_suspicious_mapping(&directory_regions));
    }

    #[test]
    fn named_pages_and_anonymous_rwx_rules() {
        let named = [
            "[bytehook-plt-trampolines]",
            "[bytehook-stack]",
            "[anon:shadowhook-enter]",
            "[shadowhook-hub-trampo]",
            "[anon:shadowhook-hub-stack]",
            "[anon:shadowhook-island]",
        ];
        for path in named {
            let region = region_with("rwxp", Some(path));
            assert!(has_android_named_page(path), "named page: {path}");
            assert!(suspicious_mapping(&region), "named page suspicious: {path}");
        }

        let plain_rwx = region_with("rwxp", None);
        assert!(!suspicious_mapping(&plain_rwx));
        assert!(is_anonymous_rwx_mapping(&plain_rwx));
        assert!(regions_have_anonymous_rwx(&[plain_rwx]));

        let dalvik = region_with("rwxp", Some("[anon:dalvik-main space]"));
        assert!(!is_anonymous_rwx_mapping(&dalvik));
        assert!(!suspicious_mapping(&dalvik));

        let shared_rwx = region_with("rwxs", None);
        assert!(!is_anonymous_rwx_mapping(&shared_rwx));
        assert!(!suspicious_mapping(&shared_rwx));

        let rw_only = region_with("rw-p", None);
        assert!(!is_anonymous_rwx_mapping(&rw_only));
    }

    #[test]
    fn memfd_and_deleted_rules() {
        let small_jit =
            parse_one("7f0000000000-7f0000400000 rwxp 00000000 00:01 5 /memfd:jit-cache (deleted)");
        assert_eq!(region_size(&small_jit), 4 * 1024 * 1024);
        assert!(!suspicious_mapping(&small_jit));

        let big_jit =
            parse_one("7f0000000000-7f0000900000 rwxp 00000000 00:01 5 /memfd:jit-cache (deleted)");
        assert!(region_size(&big_jit) > JIT_CACHE_SUSPICIOUS_BYTES);
        assert!(suspicious_mapping(&big_jit));

        let big_jit_rx =
            parse_one("7f0000000000-7f0000900000 r-xp 00000000 00:01 5 /memfd:jit-cache (deleted)");
        assert!(!suspicious_mapping(&big_jit_rx));

        let big_jit_shared =
            parse_one("7f0000000000-7f0000900000 rwxs 00000000 00:01 5 /memfd:jit-cache (deleted)");
        assert!(!suspicious_mapping(&big_jit_shared));

        let evil_memfd = region_with("rwxp", Some("memfd:payload"));
        assert!(suspicious_mapping(&evil_memfd));
        let nonexec_memfd = region_with("rw-p", Some("memfd:payload"));
        assert!(!suspicious_mapping(&nonexec_memfd));
        let frida_memfd = region_with("rw-p", Some("memfd:frida-agent (deleted)"));
        assert!(suspicious_mapping(&frida_memfd));

        let deleted_exec = region_with("r-xp", Some("/tmp/libfoo.so (deleted)"));
        assert!(suspicious_mapping(&deleted_exec));
        let deleted_data = region_with("rw-p", Some("/tmp/data.bin (deleted)"));
        assert!(!suspicious_mapping(&deleted_data));
    }

    #[test]
    fn classify_region_covers_all_kinds() {
        let text = b"\
1000-2000 r-xp 00000000 08:01 1 /usr/lib/libfoo.so\n\
2000-3000 r-xp 00000000 08:01 2 /usr/bin/app\n\
3000-4000 r--p 00000000 08:01 3 /usr/lib/libdata.so\n\
4000-5000 rwxp 00000000 00:00 0\n\
5000-6000 r-xp 00000000 00:00 0\n\
6000-7000 rw-p 00000000 00:00 0\n\
7000-8000 rwxp 00000000 00:01 4 /memfd:jit-cache (deleted)\n\
8000-9000 r-xp 00000000 08:01 5 /tmp/libgone.so (deleted)\n\
9000-a000 rwxp 00000000 08:01 6 /usr/lib/libwritable.so\n\
a000-b000 --xp 00000000 00:00 0\n";
        let regions = parse_maps(text);
        assert_eq!(regions.len(), 10);
        assert_eq!(classify_region(&regions, 0x1000), RegionKind::ModuleImage);
        assert_eq!(
            classify_region(&regions, 0x2000),
            RegionKind::OtherFileImage
        );
        assert_eq!(classify_region(&regions, 0x3000), RegionKind::NonExecutable);
        assert_eq!(classify_region(&regions, 0x4000), RegionKind::PrivateRwx);
        assert_eq!(classify_region(&regions, 0x5000), RegionKind::PrivateRx);
        assert_eq!(classify_region(&regions, 0x6000), RegionKind::Anonymous);
        assert_eq!(classify_region(&regions, 0x7000), RegionKind::Memfd);
        assert_eq!(classify_region(&regions, 0x8000), RegionKind::Deleted);
        assert_eq!(classify_region(&regions, 0x9000), RegionKind::PrivateRwx);
        assert_eq!(classify_region(&regions, 0xa000), RegionKind::Unknown);
        assert_eq!(classify_region(&regions, 0xb000), RegionKind::Unmapped);
        assert_eq!(classify_region(&regions, 0), RegionKind::Unmapped);
        assert!(region_of(&regions, 0x1fff).is_some());
        assert!(region_of(&regions, 0x2000).is_some());
        assert!(region_of(&regions, 0x1000).is_some());
        assert!(region_of(&regions, 0x0fff).is_none());
    }

    #[test]
    fn module_baseline_and_unexpected_diff() {
        let text = b"\
1000-2000 r-xp 00000000 08:01 1 /usr/lib/libc.so.6\n\
2000-3000 r-xp 00000000 08:01 2 /usr/lib/libapp.so\n\
3000-4000 rw-p 00000000 08:01 3 /usr/lib/libapp.so\n\
4000-5000 r-xp 00000000 08:01 4 /usr/lib/libapp.so\n\
5000-6000 rw-p 00000000 00:00 0 [heap]\n\
6000-7000 r-xp 00000000 00:01 5 memfd:memfdcode\n";
        let regions = parse_maps(text);
        let modules = capture_modules(&regions);
        assert_eq!(
            modules,
            alloc::vec![
                String::from("/usr/lib/libapp.so"),
                String::from("/usr/lib/libc.so.6")
            ]
        );

        let baseline = alloc::vec![
            String::from("/usr/lib/libapp.so"),
            String::from("/usr/lib/libm.so.6")
        ];
        let current = alloc::vec![
            String::from("/usr/lib/libapp.so"),
            String::from("/usr/lib/libm.so.6"),
            String::from("/usr/lib/librt.so.1"),
            String::from("/usr/lib/libpthread.so.0"),
            String::from("/usr/lib/libm.so.6"),
        ];
        assert_eq!(
            unexpected_modules(&baseline, &current),
            alloc::vec![
                String::from("/usr/lib/libpthread.so.0"),
                String::from("/usr/lib/librt.so.1")
            ]
        );
        assert!(unexpected_modules(&current, &current).is_empty());
        assert!(unexpected_modules(&current, &baseline).is_empty());

        assert!(is_legacy_residual_lib("/usr/lib/librt.so.1"));
        assert!(is_legacy_residual_lib("/usr/lib/libpthread-2.31.so"));
        assert!(is_legacy_residual_lib("/system/lib64/libm.so"));
        assert!(is_legacy_residual_lib("/usr/lib/libdl.so.2"));
        assert!(!is_legacy_residual_lib("/usr/lib/libmagic.so.1"));
        assert!(!is_legacy_residual_lib("/usr/lib/libnormal.so"));
        assert_eq!(
            residual_legacy_libs(&current),
            alloc::vec![
                String::from("/usr/lib/libm.so.6"),
                String::from("/usr/lib/libpthread.so.0"),
                String::from("/usr/lib/librt.so.1")
            ]
        );
    }

    #[test]
    fn scan_probes_return_verifiable_tokens_when_decidable() {
        for token in [maps(), maps_suspicious(), anonymous_rwx()]
            .into_iter()
            .flatten()
        {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn self_maps_probes_decide_on_linux() {
        let regions = read_self_maps().expect("read /proc/self/maps");
        assert!(!regions.is_empty());
        assert!(maps().is_some());
        assert!(maps_suspicious().is_some());
        assert!(anonymous_rwx().is_some());
    }

    #[test]
    fn unexpected_libs_token_verifies_when_decidable() {
        for _ in 0..2 {
            if let Some(token) = unexpected_libs() {
                assert!(verify(token).is_ok());
            }
        }
    }
}
