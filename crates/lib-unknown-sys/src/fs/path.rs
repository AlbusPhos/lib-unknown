// SPDX-License-Identifier: MPL-2.0

//! 平台原生路径：借用 [`Path`] 与（启用 `"alloc"` 时）拥有型 [`PathBuf`]。
//!
//! - Unix：[`Path`] 就是 [`core::ffi::CStr`]，即 NUL 结尾的任意字节串；`c"..."`、
//!   `CString`、`&CStr` 均可直接传入。
//! - Windows：[`Path`] 是 NUL 结尾 UTF-16 `WideStr`，可用 `WideStr::from_utf8`
//!   编码到调用方提供的缓冲区。
//!
//! [`PathBuf`] 是平台原生的拥有型路径（Unix `CString`、Windows `Vec<u16>`），
//! 由 `"alloc"` 特性启用。

/// 平台原生借用路径。
#[cfg(unix)]
pub type Path = core::ffi::CStr;

/// 平台原生借用路径（NUL 结尾 UTF-16）。
#[cfg(windows)]
pub type Path = crate::os::win::path::WideStr;

#[cfg(all(feature = "alloc", unix))]
mod owned {
    use super::Path;
    use crate::io;
    use alloc::ffi::CString;
    use alloc::vec::Vec;

    /// 拥有型平台原生路径（Unix：NUL 结尾字节串）。
    #[derive(Clone, PartialEq, Eq)]
    pub struct PathBuf {
        inner: CString,
    }

    impl PathBuf {
        /// 由已存在的路径复制一份拥有型路径。
        #[must_use]
        pub fn from_path(path: &Path) -> Self {
            Self {
                inner: CString::from(path),
            }
        }

        /// 返回借用视图。
        #[must_use]
        pub fn as_path(&self) -> &Path {
            &self.inner
        }

        /// 追加一个路径分量（必要时插入 `/`）。
        pub fn push(&mut self, name: &Path) {
            let mut bytes = self.inner.to_bytes().to_vec();
            if !bytes.is_empty() && !bytes.ends_with(b"/") {
                bytes.push(b'/');
            }
            bytes.extend_from_slice(name.to_bytes());
            bytes.push(0);
            // SAFETY: 两个分量都来自 CStr（内部不含 NUL），唯一 NUL 位于末尾。
            self.inner = unsafe { CString::from_vec_with_nul_unchecked(bytes) };
        }

        /// 返回追加 `name` 后的新路径。
        #[must_use]
        pub fn join(&self, name: &Path) -> Self {
            let mut joined = self.clone();
            joined.push(name);
            joined
        }
    }

    impl AsRef<Path> for PathBuf {
        fn as_ref(&self) -> &Path {
            &self.inner
        }
    }

    impl core::fmt::Debug for PathBuf {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_tuple("PathBuf").field(&self.inner).finish()
        }
    }

    impl TryFrom<&str> for PathBuf {
        type Error = io::Error;

        fn try_from(text: &str) -> io::Result<Self> {
            Self::try_from(text.as_bytes())
        }
    }

    impl core::str::FromStr for PathBuf {
        type Err = io::Error;

        fn from_str(text: &str) -> io::Result<Self> {
            <Self as TryFrom<&str>>::try_from(text)
        }
    }

    impl TryFrom<&[u8]> for PathBuf {
        type Error = io::Error;

        fn try_from(bytes: &[u8]) -> io::Result<Self> {
            CString::new(Vec::from(bytes))
                .map(|inner| Self { inner })
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput))
        }
    }
}

#[cfg(all(feature = "alloc", windows))]
mod owned {
    use super::Path;
    use crate::io;
    use crate::os::win::path::WideStr;
    use alloc::vec::Vec;

    /// 拥有型平台原生路径（Windows：NUL 结尾 UTF-16）。
    #[derive(Clone, PartialEq, Eq)]
    pub struct PathBuf {
        units: Vec<u16>,
    }

    impl PathBuf {
        /// 由已存在的路径复制一份拥有型路径。
        #[must_use]
        pub fn from_path(path: &Path) -> Self {
            Self {
                units: path.as_slice().to_vec(),
            }
        }

        /// 返回借用视图。
        #[must_use]
        pub fn as_path(&self) -> &Path {
            // SAFETY: `PathBuf` 的不变式保证 `units` 以 NUL 结尾且内部无 NUL；
            // `WideStr` 是 `[u16]` 的透明包装。
            unsafe { &*(self.units.as_slice() as *const [u16] as *const WideStr) }
        }

        /// 追加一个路径分量（必要时插入 `\`）。
        pub fn push(&mut self, name: &Path) {
            let mut units = self.units.clone();
            // 去掉结尾 NUL，按需补分隔符后再统一补回。
            let _ = units.pop();
            if !units.is_empty() && !matches!(units.last(), Some(&0x5c) | Some(&0x2f)) {
                units.push(u16::from(b'\\'));
            }
            units.extend_from_slice(name.as_path_slice());
            units.push(0);
            self.units = units;
        }

        /// 返回追加 `name` 后的新路径。
        #[must_use]
        pub fn join(&self, name: &Path) -> Self {
            let mut joined = self.clone();
            joined.push(name);
            joined
        }
    }

    impl AsRef<Path> for PathBuf {
        fn as_ref(&self) -> &Path {
            self.as_path()
        }
    }

    impl core::fmt::Debug for PathBuf {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_tuple("PathBuf").field(&self.units).finish()
        }
    }

    impl TryFrom<&str> for PathBuf {
        type Error = io::Error;

        fn try_from(text: &str) -> io::Result<Self> {
            let mut units = Vec::with_capacity(text.len() + 1);
            for unit in text.encode_utf16() {
                if unit == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput));
                }
                units.push(unit);
            }
            units.push(0);
            Ok(Self { units })
        }
    }

    impl core::str::FromStr for PathBuf {
        type Err = io::Error;

        fn from_str(text: &str) -> io::Result<Self> {
            <Self as TryFrom<&str>>::try_from(text)
        }
    }

    impl TryFrom<&[u16]> for PathBuf {
        type Error = io::Error;

        fn try_from(units: &[u16]) -> io::Result<Self> {
            if units.contains(&0) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput));
            }
            let mut owned = Vec::with_capacity(units.len() + 1);
            owned.extend_from_slice(units);
            owned.push(0);
            Ok(Self { units: owned })
        }
    }
}

#[cfg(feature = "alloc")]
pub use owned::PathBuf;
