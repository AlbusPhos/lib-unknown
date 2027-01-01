// SPDX-License-Identifier: MPL-2.0

//! Windows 原生路径：NUL 结尾 UTF-16（`WideStr`）。
//!
//! Windows 的文件 API 统一接收 `*const u16` 形式的 NUL 结尾 UTF-16 路径。本模块
//! 提供零拷贝的借用类型 [`WideStr`]；运行时字符串可用 [`WideStr::from_utf8`]
//! 编码到调用方提供的缓冲区，不依赖堆分配。

/// Windows 路径长度上限：UTF-16 单元数（含分隔符，不含结尾 NUL）。
pub(crate) const MAX_PATH_UNITS: usize = 1024;

/// NUL 结尾的 UTF-16 字符串切片。
///
/// 与 `[u16]` 二进制兼容（`repr(transparent)`）；内部不包含 NUL，最后一个单元
/// 一定是 0。
#[repr(transparent)]
pub struct WideStr([u16]);

impl WideStr {
    /// 由已含结尾 NUL 的 UTF-16 切片构造；内部 NUL 或缺少结尾 NUL 时返回 `None`。
    #[must_use]
    pub fn from_slice_with_nul(units: &[u16]) -> Option<&Self> {
        let (last, body) = units.split_last()?;
        if *last != 0 || body.contains(&0) {
            return None;
        }
        // SAFETY: `WideStr` 是 `[u16]` 的透明包装，且已校验 NUL 结尾与无内部 NUL。
        Some(unsafe { &*(units as *const [u16] as *const Self) })
    }

    /// 把 UTF-8 字符串编码为 NUL 结尾 UTF-16 写入 `buf`，返回借用视图。
    ///
    /// 字符串包含 NUL 或 `buf` 容量不足（含结尾 NUL）时返回 `None`。
    ///
    /// # Examples
    ///
    /// ```rust
    /// use lib_unknown_sys::os::win::path::WideStr;
    ///
    /// let mut buf = [0u16; 32];
    /// let path = WideStr::from_utf8("C:\\temp", &mut buf).unwrap();
    /// assert_eq!(path.as_slice().last(), Some(&0));
    /// ```
    #[must_use]
    pub fn from_utf8<'a>(text: &str, buf: &'a mut [u16]) -> Option<&'a Self> {
        let mut len = 0usize;
        for unit in text.encode_utf16() {
            if unit == 0 || len >= buf.len() {
                return None;
            }
            buf[len] = unit;
            len += 1;
        }
        if len >= buf.len() {
            return None;
        }
        buf[len] = 0;
        // SAFETY: 已写入结尾 NUL 且编码产生的单元都不为 0。
        Some(unsafe { &*(&buf[..=len] as *const [u16] as *const Self) })
    }

    /// 返回含结尾 NUL 的原始 UTF-16 单元。
    #[must_use]
    pub fn as_slice(&self) -> &[u16] {
        &self.0
    }

    /// 返回不含结尾 NUL 的路径单元。
    #[must_use]
    pub fn as_path_slice(&self) -> &[u16] {
        &self.0[..self.0.len().saturating_sub(1)]
    }

    /// 路径单元数（含结尾 NUL）。
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 路径是否为空（`len()` 仅统计结尾 NUL）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.len() <= 1
    }
}

impl AsRef<WideStr> for WideStr {
    fn as_ref(&self) -> &WideStr {
        self
    }
}

impl core::fmt::Debug for WideStr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("WideStr").field(&self.as_slice()).finish()
    }
}
