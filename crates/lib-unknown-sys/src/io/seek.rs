// SPDX-License-Identifier: MPL-2.0

//! `std::io::Seek` 风格的定位 trait。

use super::error::Result;

/// 定位的基准点，语义与 `std::io::SeekFrom` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekFrom {
    /// 从数据源开头起算的绝对偏移。
    Start(u64),
    /// 相对数据源末尾的偏移（通常为非正数）。
    End(i64),
    /// 相对当前位置的偏移。
    Current(i64),
}

/// 改变数据源内部的读写位置。
pub trait Seek {
    /// 把读写位置移动到 `pos`，返回移动后的绝对位置。
    ///
    /// # Errors
    ///
    /// 数据源不可定位、偏移超出可表示范围或被信号打断时返回 [`crate::io::Error`]。
    fn seek(&mut self, pos: SeekFrom) -> Result<u64>;

    /// 返回当前读写位置（等价于 `seek(SeekFrom::Current(0))`）。
    ///
    /// # Errors
    ///
    /// 同 [`Seek::seek`]。
    fn stream_position(&mut self) -> Result<u64> {
        self.seek(SeekFrom::Current(0))
    }
}

impl<S: Seek + ?Sized> Seek for &mut S {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        (**self).seek(pos)
    }
}
