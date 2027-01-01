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

    /// 若底层为连续只读内存（`&[u8]`、只读 mmap 或等效文件映射），返回完整借用切片。
    ///
    /// 返回切片的有效期覆盖 `&self`。任意进程地址读取器或可能跨未映射页的
    /// 视图必须保持默认的 `None`，继续使用 [`Self::read`] 拷贝回退。
    fn as_slice(&self) -> Option<&[u8]> {
        None
    }

    /// 从 `offset` 借用恰好 `len` 字节；底层不支持连续切片或越界时返回 `None`。
    fn slice_at(&self, offset: u64, len: usize) -> Option<&[u8]> {
        let slice = self.as_slice()?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        slice.get(start..end)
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

    fn as_slice(&self) -> Option<&[u8]> {
        Some(self.data)
    }
}

/// 从 `offset` 精确读取 `out.len()` 字节。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_exact_at<R: ReadAt + ?Sized>(reader: &R, offset: u64, out: &mut [u8]) -> Result<()> {
    let mut filled = 0usize;
    while filled < out.len() {
        let position = offset
            .checked_add(u64::try_from(filled).map_err(|_| ParseError::Overflow)?)
            .ok_or(ParseError::Overflow)?;
        let count = reader
            .read(position, &mut out[filled..])
            .ok_or(ParseError::Truncated)?;
        if count == 0 {
            return Err(ParseError::Truncated);
        }
        if count > out.len() - filled {
            return Err(ParseError::Truncated);
        }
        filled += count;
    }
    Ok(())
}

/// 从 `offset` 读取一个小端 `u8`。
///
/// # Errors
///
/// 读取不足或失败时返回 [`ParseError::Truncated`]。
#[poly]
pub fn read_u8<R: ReadAt + ?Sized>(reader: &R, offset: u64) -> Result<u8> {
    if let Some(bytes) = reader.slice_at(offset, 1) {
        return Ok(bytes[0]);
    }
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
    if let Some(bytes) = reader.slice_at(offset, 2) {
        return Ok(u16::from_le_bytes([bytes[0], bytes[1]]));
    }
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
    if let Some(bytes) = reader.slice_at(offset, 4) {
        return Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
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
    if let Some(bytes) = reader.slice_at(offset, 8) {
        return Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    struct CopyOnlyReader<'a>(&'a [u8]);

    impl ReadAt for CopyOnlyReader<'_> {
        fn read(&self, offset: u64, out: &mut [u8]) -> Option<usize> {
            if out.is_empty() {
                return Some(0);
            }
            let offset = usize::try_from(offset).ok()?;
            if offset >= self.0.len() {
                return Some(0);
            }
            let count = (self.0.len() - offset).min(out.len());
            out[..count].copy_from_slice(&self.0[offset..offset + count]);
            Some(count)
        }

        fn len(&self) -> Option<u64> {
            Some(self.0.len() as u64)
        }
    }

    #[test]
    fn scalar_reads_use_slice_fast_path_and_copy_fallback() {
        let data = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        let slice = SliceReader::new(&data);
        let copy = CopyOnlyReader(&data);
        assert_eq!(ReadAt::as_slice(&slice), Some(&data[..]));
        assert_eq!(ReadAt::as_slice(&copy), None);
        assert_eq!(ReadAt::slice_at(&slice, 2, 4), Some(&data[2..6]));
        assert_eq!(ReadAt::slice_at(&copy, 2, 4), None);
        assert_eq!(read_u8(&slice, 1), Ok(0x22));
        assert_eq!(read_u8(&copy, 1), Ok(0x22));
        assert_eq!(read_u16(&slice, 2), Ok(0x4433));
        assert_eq!(read_u16(&copy, 2), Ok(0x4433));
        assert_eq!(read_u32(&slice, 1), Ok(0x5544_3322));
        assert_eq!(read_u32(&copy, 1), Ok(0x5544_3322));
        assert_eq!(read_u64(&slice, 1), Ok(0x9988_7766_5544_3322));
        assert_eq!(read_u64(&copy, 1), Ok(0x9988_7766_5544_3322));
        assert_eq!(read_u32(&slice, 6), Err(ParseError::Truncated));
        assert_eq!(read_u32(&copy, 6), Err(ParseError::Truncated));
    }
}
