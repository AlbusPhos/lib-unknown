// SPDX-License-Identifier: MPL-2.0

//! `std::io::Read` 风格的读取 trait。

use super::error::{Error, ErrorKind, Result};

/// 从数据源读取字节。
///
/// 只实现 [`Read::read`] 即可；[`Read::read_exact`] 的默认实现负责处理短读与
/// `EINTR` 重试。
pub trait Read {
    /// 读取若干字节到 `buf`，返回实际读取的字节数。
    ///
    /// 返回 `Ok(0)` 表示已到达数据源末尾（对套接字等无 EOF 的数据源则表示当前
    /// 没有可读数据）；被信号打断时返回 [`ErrorKind::Interrupted`]，调用方应重试。
    ///
    /// # Errors
    ///
    /// 数据源不可读、已关闭或被信号打断时返回 [`Error`]。
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

    /// 读满 `buf`；提前到达末尾时返回 [`ErrorKind::UnexpectedEof`]。
    ///
    /// # Errors
    ///
    /// - 数据源提前结束：[`ErrorKind::UnexpectedEof`]；
    /// - 读取失败：透传 [`Read::read`] 的错误（`Interrupted` 会自动重试）。
    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.read(buf) {
                Ok(0) => break,
                Ok(n) => buf = &mut buf[n..],
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        if buf.is_empty() {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::UnexpectedEof))
        }
    }
}

impl Read for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = buf.len().min(self.len());
        buf[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Ok(n)
    }
}

impl<R: Read + ?Sized> Read for &mut R {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        (**self).read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::Read;
    use crate::io::error::{Error, ErrorKind};

    /// 每次只返回固定字节数、并在指定次数后报告 `EINTR` 的读取器。
    struct Chunky {
        data: &'static [u8],
        chunk: usize,
        interrupts: usize,
    }

    impl Read for Chunky {
        fn read(&mut self, buf: &mut [u8]) -> super::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts -= 1;
                return Err(Error::new(ErrorKind::Interrupted));
            }
            let n = buf.len().min(self.chunk).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn slice_read_consumes_prefix() {
        let mut data = b"abcdef".as_slice();
        let mut buf = [0u8; 4];
        assert_eq!(data.read(&mut buf).unwrap(), 4);
        assert_eq!(&buf, b"abcd");
        assert_eq!(data, b"ef");
    }

    #[test]
    fn read_exact_retries_interrupts_and_short_reads() {
        let mut reader = Chunky {
            data: b"hello",
            chunk: 2,
            interrupts: 2,
        };
        let mut buf = [0u8; 5];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn read_exact_reports_unexpected_eof() {
        let mut reader = Chunky {
            data: b"hi",
            chunk: 8,
            interrupts: 0,
        };
        let mut buf = [0u8; 4];
        let err = reader.read_exact(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }
}
