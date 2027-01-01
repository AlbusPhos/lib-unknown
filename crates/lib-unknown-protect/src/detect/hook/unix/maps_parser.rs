// SPDX-License-Identifier: MPL-2.0

//! `/proc/self/maps` 与 `smaps` 共用的单行解析与字节解析原语。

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

/// 去除行尾的 `\r`。
#[poly]
pub(crate) fn strip_cr(line: &[u8]) -> &[u8] {
    match line.split_last() {
        Some((b'\r', rest)) => rest,
        _ => line,
    }
}

/// 从 `rest` 读取下一个以 ASCII 空白分隔的 token，并前移 `rest`。
#[poly]
pub(crate) fn next_token<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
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
pub(crate) fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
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

/// 解析 `/proc/self/maps` / `smaps` 单行头部。
///
/// 格式：`start-end perms offset dev:dev inode [path]`。`trim_trailing_path` 为
/// `true` 时同时裁剪路径尾部 ASCII 空白（Android maps 语义），否则保留尾部
/// 空白（Linux maps / smaps 语义）。非法格式返回 `None`。
#[poly]
pub(crate) fn parse_map_line(line: &[u8], trim_trailing_path: bool) -> Option<MapEntry> {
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

    let perms = parse_perms(perms)?;
    let offset = parse_hex_u64(offset)?;
    let colon = dev.iter().position(|&byte| byte == b':')?;
    let dev_major = u32::try_from(parse_hex_u64(&dev[..colon])?).ok()?;
    let dev_minor = u32::try_from(parse_hex_u64(&dev[colon + 1..])?).ok()?;
    let inode = parse_dec_u64(inode)?;

    while rest.first().is_some_and(|byte| byte.is_ascii_whitespace()) {
        rest = &rest[1..];
    }
    if trim_trailing_path {
        while rest.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
            rest = &rest[..rest.len() - 1];
        }
    }
    let path = if rest.is_empty() {
        None
    } else {
        Some(rest.to_vec())
    };

    Some(MapEntry {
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
