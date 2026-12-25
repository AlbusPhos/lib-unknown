//! 自身与关键系统库的函数序言完整性探针。
//!
//! 读取函数入口前 32 字节，与映射对应磁盘文件偏移处的字节比较，
//! 用于发现 inline hook 对函数序言的改写。自身探针使用 `#[inline(never)]` 哨兵
//! 函数；关键库探针经 `lib_unknown_sys::resolve` 解析 `write` / `read` / `open`
//! / `close` 等 libc 函数地址后逐字节比对。
//!
//! 比较前会先通过 `/proc/self/maps` 确认目标地址完整落在可读映射内，避免读取
//! 不可读页触发 `SIGSEGV`；无法定位映射、映射来自匿名 / memfd / 已删除文件或
//! 磁盘读取失败时返回 `None`（无法判定），不按通过处理。

#![allow(dead_code)]

use lib_unknown_polymorphism::poly;

/// 每个函数序言的比较长度。
const PROLOGUE_LEN: usize = 32;

/// x86_64 CET 间接分支跟踪前缀 `endbr64`。
const ENDBR64: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFA];

/// x86 32 位 CET 间接分支跟踪前缀 `endbr32`。
const ENDBR32: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFB];

/// 判断字节序列是否以 CET `endbr64` / `endbr32` 前缀开头。
#[poly]
fn is_endbr(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && (bytes.starts_with(&ENDBR64) || bytes.starts_with(&ENDBR32))
}

/// 比较运行时序言字节与磁盘序言字节是否一致。
///
/// 两侧长度必须相同且非空；若双方以相同的 `endbr64` / `endbr32` 前缀开头，
/// 跳过该前缀后比较函数体，否则按完整字节比较。任何一侧缺少或改写该前缀都会
/// 在完整比较中体现为差异。纯函数，不访问系统状态。
#[poly]
pub(crate) fn prologue_bytes_match(runtime: &[u8], disk: &[u8]) -> bool {
    if runtime.is_empty() || runtime.len() != disk.len() {
        return false;
    }
    if runtime.len() >= 4 && runtime[..4] == disk[..4] && is_endbr(&runtime[..4]) {
        return runtime[4..] == disk[4..];
    }
    runtime == disk
}

/// 判断字节切片 `haystack` 是否包含非空子串 `needle`。
#[poly]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// 判断映射路径是否是可用于磁盘比对的可信普通文件路径。
///
/// 仅接受以 `/` 开头的绝对路径；带 ` (deleted)` 后缀、包含 `memfd:` 或
/// 匿名 / 特殊映射路径（非 `/` 开头）返回 `false`。
#[poly]
fn usable_disk_path(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && !path.ends_with(b" (deleted)")
        && !contains_bytes(path, b"memfd:")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::{PROLOGUE_LEN, prologue_bytes_match, usable_disk_path};

    use alloc::vec::Vec;
    use core::ffi::CStr;

    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::os::unix::fd::{close, lseek, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags::{O_CLOEXEC, O_RDONLY, SEEK_SET};

    use crate::detect::hook::linux::smaps::{
        MapEntry, errno_of, read_process_memory, read_self_maps,
    };

    /// Linux / Android 上 `EINTR` 的稳定数值。
    const EINTR: isize = 4;

    /// 位于自身可执行映像内的哨兵函数。
    ///
    /// 以 `#[poly(inline = 0.0)]` 强制 `#[inline(never)]`，保证存在独立函数体与
    /// 可定位的虚拟地址，供 [`prologue_self`] 读取序言并与磁盘映像比较。
    #[poly(inline = 0.0, cold = 0.0)]
    fn self_canary(seed: u64) -> u64 {
        seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678
    }

    /// 把布尔判定结果编码为不透明谓词令牌。
    #[poly]
    fn encode_pass(pass: bool) -> u64 {
        let mut ret = lib_unknown_opaque::opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(pass));
        ret
    }

    /// 从 `path` 指向的普通文件读取 `offset` 处的 `out.len()` 字节。
    ///
    /// 打开失败、偏移不可表示、读取不足（EOF 或错误）时返回 `None`；
    /// `EINTR` 自动重试。
    #[poly]
    fn read_disk_bytes(path: &[u8], offset: u64, out: &mut [u8]) -> Option<()> {
        let mut c_path = Vec::with_capacity(path.len() + 1);
        c_path.extend_from_slice(path);
        c_path.push(0);
        let c_path = CStr::from_bytes_with_nul(&c_path).ok()?;
        let offset = isize::try_from(offset).ok()?;
        let fd = open(c_path, O_RDONLY | O_CLOEXEC, 0).ok()?;

        if lseek(fd, offset, SEEK_SET).is_err() {
            let _ = close(fd);
            return None;
        }
        let mut filled = 0usize;
        while filled < out.len() {
            match read(fd, &mut out[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) if errno_of(&error) == EINTR => continue,
                Err(_) => break,
            }
        }
        let _ = close(fd);
        if filled == out.len() { Some(()) } else { None }
    }

    /// 比较 `addr` 处函数序言与磁盘文件对应偏移处的字节。
    ///
    /// 返回 `Some(true)` 表示一致、`Some(false)` 表示存在差异；地址未落在
    /// 映射内、映射不可读、路径不可用于磁盘比对、地址换算溢出或磁盘读取失败
    /// 时返回 `None`。
    #[poly]
    fn prologue_at(addr: usize, maps: &[MapEntry]) -> Option<bool> {
        let region = maps
            .iter()
            .find(|entry| entry.contains_range(addr, PROLOGUE_LEN))?;
        if !region.perms.read {
            return None;
        }
        let path = region.path.as_deref()?;
        if !usable_disk_path(path) {
            return None;
        }
        let file_offset = region.file_offset_of(addr)?;

        let mut runtime = [0u8; PROLOGUE_LEN];
        let mut disk = [0u8; PROLOGUE_LEN];
        read_process_memory(addr, &mut runtime, maps)?;
        read_disk_bytes(path, file_offset, &mut disk)?;
        Some(prologue_bytes_match(&runtime, &disk))
    }

    /// Linux / Android 上的自身序言探针实现。
    #[poly]
    pub(super) fn prologue_self_linux() -> Option<u64> {
        let maps = read_self_maps()?;
        let canary: fn(u64) -> u64 = core::hint::black_box(self_canary);
        let addr = canary as usize;
        let pass = prologue_at(addr, &maps)?;
        Some(encode_pass(pass))
    }

    /// Linux / Android 上的关键系统库序言探针实现。
    ///
    /// 逐个解析 `write` / `read` / `open` / `close`；无法解析的函数跳过，
    /// 映射不可用或磁盘读取失败同样跳过（`None` 不参与判定）。至少一个函数
    /// 可判定时编码聚合结果；全部不可判定返回 `None`。
    #[poly]
    pub(super) fn prologue_libs_linux() -> Option<u64> {
        let maps = read_self_maps()?;
        let names: [&CStr; 4] = [c"write", c"read", c"open", c"close"];
        let mut judged = false;
        let mut pass = true;

        for name in names {
            // SAFETY: 仅把解析出的函数指针转换为地址用于磁盘/内存字节比较，
            // 不调用该函数；`T` 的占位签名不会被解引用或调用。
            let function =
                unsafe { lib_unknown_sys::resolve::resolve::<unsafe extern "C" fn()>(name) };
            let Some(function) = function else {
                continue;
            };
            if let Some(matches) = prologue_at(function as usize, &maps) {
                judged = true;
                if !matches {
                    pass = false;
                    break;
                }
            }
        }

        if !judged {
            return None;
        }
        Some(encode_pass(pass))
    }
}

/// 检查当前进程自身函数的序言与磁盘映像是否一致。
///
/// 读取一个 `#[inline(never)]` 哨兵函数入口前 32 字节，经 `/proc/self/maps`
/// 换算为映射文件偏移，再与磁盘文件对应字节比较；支持跳过双方一致的
/// `endbr64` / `endbr32` 前缀。
///
/// 返回 `Some(token)`：校验令牌为 `true` 表示序言一致（通过）、`false` 表示
/// 发现差异（风险）。映射不可读、路径来自匿名 / memfd / 已删除文件、地址换算
/// 失败、磁盘读取失败或当前目标不是 Linux / Android 时返回 `None`（无法判定）。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn prologue_self() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        imp::prologue_self_linux()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// 检查关键 libc 函数序言与磁盘映像是否一致。
///
/// 通过 `lib_unknown_sys::resolve` 解析 `write` / `read` / `open` / `close`
/// 的函数地址，并逐个与映射磁盘文件对应偏移处的 32 字节比较；只比较函数体
/// 序言，不检查 lazy GOT 槽。无法解析的符号、映射来自 memfd / 已删除文件或
/// 不可读时该函数记为不可判定（不参与判定）；至少一个函数可判定时编码聚合
/// 结果，全部不可判定返回 `None`。仅比较解析到的函数入口，不调用它们。
///
/// 返回 `Some(token)`：校验令牌为 `true` 表示全部可判定函数序言一致，`false`
/// 表示至少一个函数存在差异（风险）。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn prologue_libs() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        imp::prologue_libs_linux()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// 聚合自身与关键系统库的序言完整性探针。
///
/// 调用 [`prologue_self`] 与 [`prologue_libs`]，任一返回 `Some(token)` 时用
/// `merge_token` 按逻辑与合并；返回 `None` 的子探针不参与判定，两个都不可判定
/// 时返回 `None`（无法判定，调用方不得当作通过）。校验令牌为 `true` 表示全部
/// 可判定序言一致，`false` 表示发现差异。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn prologue() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut ret = lib_unknown_opaque::opaque_true!();
        let mut judged = false;
        if let Some(token) = prologue_self() {
            crate::merge_token(&mut ret, token);
            judged = true;
        }
        if let Some(token) = prologue_libs() {
            crate::merge_token(&mut ret, token);
            judged = true;
        }
        if judged { Some(ret) } else { None }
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

    #[test]
    fn prologue_bytes_match_detects_changes() {
        let mut runtime = [0x55u8; PROLOGUE_LEN];
        let mut disk = [0x55u8; PROLOGUE_LEN];
        assert!(prologue_bytes_match(&runtime, &disk));

        disk[17] = 0xCC;
        assert!(!prologue_bytes_match(&runtime, &disk));
        disk[17] = 0x55;

        runtime[0] = 0xE9;
        assert!(!prologue_bytes_match(&runtime, &disk));
        assert!(!prologue_bytes_match(&runtime, &disk[..16]));
        assert!(!prologue_bytes_match(&[], &[]));
    }

    #[test]
    fn prologue_bytes_match_handles_endbr_prefix() {
        let mut runtime = [0x90u8; 8];
        let mut disk = [0x90u8; 8];
        runtime[..4].copy_from_slice(&ENDBR64);
        disk[..4].copy_from_slice(&ENDBR64);
        assert!(prologue_bytes_match(&runtime, &disk));

        disk[5] = 0xCC;
        assert!(!prologue_bytes_match(&runtime, &disk));
        disk[5] = 0x90;

        runtime = [0x90u8; 8];
        assert!(!prologue_bytes_match(&runtime, &disk));

        runtime[..4].copy_from_slice(&ENDBR32);
        disk[..4].copy_from_slice(&ENDBR32);
        assert!(prologue_bytes_match(&runtime, &disk));

        let embedded = [ENDBR64, ENDBR64];
        assert!(prologue_bytes_match(&embedded[0], &embedded[1]));

        let embedded = [ENDBR64, ENDBR32];
        assert!(!prologue_bytes_match(&embedded[0], &embedded[1]));
    }

    #[test]
    fn usable_disk_path_rejects_special_and_deleted() {
        assert!(usable_disk_path(b"/usr/lib/libc.so.6"));
        assert!(!usable_disk_path(b"/tmp/libfoo.so (deleted)"));
        assert!(!usable_disk_path(b""));
        assert!(!usable_disk_path(b"[vdso]"));
        assert!(!usable_disk_path(b"/memfd:jit-cache (deleted)"));
        assert!(!usable_disk_path(b"memfd:frida"));
        assert!(!usable_disk_path(b"/tmp/memfd:obj"));
        assert!(!usable_disk_path(b"/usr/lib/libc.so.6 (deleted)"));
    }

    #[test]
    fn prologue_tokens_verify_when_decidable() {
        if let Some(token) = prologue_self() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = prologue_libs() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = prologue() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn self_and_libc_prologues_match_disk_on_linux() {
        let token = prologue_self().expect("self prologue should be decidable");
        assert!(verify(token).unwrap().0, "self prologue mismatch");
        if let Some(token) = prologue_libs() {
            assert!(verify(token).unwrap().0, "libc prologue mismatch");
        }
    }
}
