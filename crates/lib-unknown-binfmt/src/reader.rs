// SPDX-License-Identifier: MPL-2.0

//! 有界只读字节源抽象与安全整数读取辅助。

use crate::error::{ParseError, Result};
use lib_unknown_polymorphism::poly;

/// 有界只读字节源。
///
/// `offset` 的具体语义由调用方/格式决定（文件偏移、镜像相对偏移或绝对地址）；
/// 实现必须只读取自身可访问范围，越界时返回 `None` 或短读取，不得 panic。
pub trait ReadAt {
    /// 从 `offset` 读取至多 `out.len()` 字节，返回实际读取字节数。
    ///
    /// 返回 `Some(0)` 表示到达输入末尾；无法访问时返回 `None`。
    fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize>;

    /// 返回输入总长度（如已知）。
    fn len(&self) -> Option<u64> {
        None
    }

    /// 输入长度是否为零（仅在长度已知时成立）。
    fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }
}

/// 基于连续字节切片的 [`ReadAt`] 实现。
#[derive(Clone, Copy, Debug)]
pub struct SliceReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceReader<'a> {
    /// 以切片构造读取器。
    #[must_use]
    #[poly]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// 返回底层切片。
    #[must_use]
    #[poly]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.data
    }
}

impl ReadAt for SliceReader<'_> {
    fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize> {
        if out.is_empty() {
            return Some(0);
        }
        let offset = usize::try_from(offset).ok()?;
        if offset >= self.data.len() {
            return Some(0);
        }
        let available = self.data.len() - offset;
        let count = available.min(out.len());
        out[..count].copy_from_slice(&self.data[offset..offset + count]);
        Some(count)
    }

    fn len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }
}

/// 从 `offset` 精确读取 `out.len()` 字节。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_exact_at<R: ReadAt + ?Sized>(reader: &R, offset: u64, out: &mut [u8]) -> Result<()> {
    let count = reader.read(offset, out).ok_or(ParseError::Truncated)?;
    if count == out.len() {
        Ok(())
    } else {
        Err(ParseError::Truncated)
    }
}

/// 从 `offset` 读取一个小端 `u8`。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_u8<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Result<u8> {
    let mut buf = [0u8; 1];
    read_exact_at(reader, offset, &mut buf)?;
    Ok(buf[0])
}

/// 从 `offset` 读取一个小端 `u16`。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_u16<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Result<u16> {
    let mut buf = [0u8; 2];
    read_exact_at(reader, offset, &mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

/// 从 `offset` 读取一个小端 `u32`。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_u32<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Result<u32> {
    let mut buf = [0u8; 4];
    read_exact_at(reader, offset, &mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

/// 从 `offset` 读取一个小端 `u64`。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_u64<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Result<u64> {
    let mut buf = [0u8; 8];
    read_exact_at(reader, offset, &mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// 校验并计算 `offset + len`。
///
/// # Errors
///
/// 加法溢出时返回 [`ParseError::Overflow`]。
#[poly]
pub fn checked_range(offset: u64, len: u64) -> Result<core::ops::Range<u64>> {
    let end = offset.checked_add(len).ok_or(ParseError::Overflow)?;
    if end < offset {
        return Err(ParseError::Overflow);
    }
    Ok(offset..end)
}
