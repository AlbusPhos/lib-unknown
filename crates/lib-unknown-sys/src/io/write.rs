// SPDX-License-Identifier: MPL-2.0

//! `std::io::Write` 风格的写入 trait。

use super::error::{Error, ErrorKind, Result};

/// 向数据汇写入字节。
///
/// 只实现 [`Write::write`] 即可；[`Write::write_all`] 的默认实现负责处理短写与
/// `EINTR` 重试。
pub trait Write {
    /// 写入 `buf` 的若干字节，返回实际写入的字节数（可能小于 `buf.len()`）。
    ///
    /// # Errors
    ///
    /// 数据汇不可写、已关闭或被信号打断时返回 [`Error`]。
    fn write(&mut self, buf: &[u8]) -> Result<usize>;

    /// 把缓冲区的内容刷到数据汇。
    ///
    /// 无缓冲的数据汇（如 fd 句柄）无需任何操作，默认直接返回 `Ok(())`。
    ///
    /// # Errors
    ///
    /// 刷新失败时返回 [`Error`]。
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    /// 写完 `buf` 的全部字节。
    ///
    /// # Errors
    ///
    /// - 写入返回 0 字节、无法继续推进：[`ErrorKind::WriteZero`]；
    /// - 写入失败：透传 [`Write::write`] 的错误（`Interrupted` 会自动重试）。
    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.write(buf) {
                Ok(0) => return Err(Error::new(ErrorKind::WriteZero)),
                Ok(n) => buf = &buf[n..],
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

impl Write for &mut [u8] {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let n = buf.len().min(self.len());
        let (head, tail) = core::mem::take(self).split_at_mut(n);
        head.copy_from_slice(&buf[..n]);
        *self = tail;
        Ok(n)
    }
}

impl<W: Write + ?Sized> Write for &mut W {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        (**self).write(buf)
    }

    fn flush(&mut self) -> Result<()> {
        (**self).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::Write;
    use crate::io::error::{Error, ErrorKind};

    /// 每次只接受固定字节数、并在指定次数后报告 `EINTR` 的写入器。
    struct Chunky {
        written: usize,
        chunk: usize,
        interrupts: usize,
        zero_after: Option<usize>,
    }

    impl Write for Chunky {
        fn write(&mut self, buf: &[u8]) -> super::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts -= 1;
                return Err(Error::new(ErrorKind::Interrupted));
            }
            if self.zero_after.is_some_and(|limit| self.written >= limit) {
                return Ok(0);
            }
            let n = buf.len().min(self.chunk);
            self.written += n;
            Ok(n)
        }
    }

    #[test]
    fn slice_write_fills_prefix() {
        let mut storage = [0u8; 4];
        let mut sink = storage.as_mut_slice();
        assert_eq!(sink.write(b"abcdef").unwrap(), 4);
        assert!(sink.is_empty());
        assert_eq!(&storage, b"abcd");
    }

    #[test]
    fn write_all_retries_interrupts_and_short_writes() {
        let mut writer = Chunky {
            written: 0,
            chunk: 2,
            interrupts: 2,
            zero_after: None,
        };
        writer.write_all(b"hello").unwrap();
        assert_eq!(writer.written, 5);
    }

    #[test]
    fn write_all_reports_write_zero() {
        let mut writer = Chunky {
            written: 0,
            chunk: 2,
            interrupts: 0,
            zero_after: Some(2),
        };
        let err = writer.write_all(b"hello").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
    }
}
