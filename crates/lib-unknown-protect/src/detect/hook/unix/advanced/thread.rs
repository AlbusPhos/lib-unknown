//! 线程数基线探针（Linux / Android）。
//!
//! Frida 17 等现代注入框架会伪装线程名，线程数量变化只能作为**弱辅助信号**：
//! 线程池扩容、运行时惰性建线程、GC / 终结器线程或正常业务线程的创建与退出都会
//! 改变计数，噪声较大；不得单独据此定罪。应先调用 [`thread_count`] 或
//! [`calibrate_thread_count`] 在干净状态建立基线，再在相同场景下比较。
//!
//! 基线保存在进程内静态互斥量中；并发调用或锁被占用时返回 `None`，不阻塞等待。
//! 非 Linux / Android 目标上公开函数返回 `None`（[`reset_thread_baseline`] 返回
//! `false`）。

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use core::ffi::CStr;

    use lib_unknown_hide::hide_bytes;
    use lib_unknown_lock::Mutex;
    use lib_unknown_opaque::opaque_true;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::os::linux::errno;
    use lib_unknown_sys::os::unix::fd::{close, read};
    use lib_unknown_sys::os::unix::fs::open;
    use lib_unknown_sys::syscall::flags;

    use super::super::common::syscall_errno;

    /// `/proc/self/status` 有界读取缓冲区大小；`Threads:` 字段位于文件前部。
    const STATUS_BUFFER_LEN: usize = 4096;

    /// 被信号打断时重试读取的 errno。
    const EINTR: usize = errno::EINTR as usize;

    /// 最近一次记录的线程数基线；`None` 表示尚未校准。
    static THREAD_BASELINE: Mutex<Option<usize>> = Mutex::new(None);

    /// 判断字段分隔空白（空格、制表符与回车）。
    #[poly]
    fn is_space(byte: u8) -> bool {
        byte == b' ' || byte == b'\t' || byte == b'\r'
    }

    /// 解析单行 `Threads:<空白><十进制数>`；格式非法或缺失数值时返回 `None`。
    #[poly]
    fn parse_threads_line(line: &[u8], prefix: &[u8]) -> Option<usize> {
        let rest = line.strip_prefix(prefix)?;
        let mut start = 0usize;
        let mut end = rest.len();

        while start < end && is_space(rest[start]) {
            start += 1;
        }
        while end > start && is_space(rest[end - 1]) {
            end -= 1;
        }
        if start == end {
            return None;
        }

        let mut value = 0usize;
        for &byte in &rest[start..end] {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value
                .checked_mul(10)?
                .checked_add(usize::from(byte - b'0'))?;
        }
        Some(value)
    }

    /// 从 `/proc/self/status` 内容中解析 `Threads:` 字段。
    ///
    /// `complete` 为 `false`（缓冲区写满仍未读到 EOF）时忽略末尾未以换行结束的
    /// 不完整行，避免把截断的数字误当作完整线程数。
    #[poly]
    fn parse_threads_status(contents: &[u8], complete: bool) -> Option<usize> {
        let prefix_bytes = hide_bytes!(b"Threads:");
        let prefix = &prefix_bytes[..];

        let mut start = 0usize;
        let mut index = 0usize;
        while index < contents.len() {
            if contents[index] == b'\n' {
                if let Some(value) = parse_threads_line(&contents[start..index], prefix) {
                    return Some(value);
                }
                start = index + 1;
            }
            index += 1;
        }

        if complete {
            parse_threads_line(&contents[start..], prefix)
        } else {
            None
        }
    }

    /// 读取当前进程线程数；打开/读取失败或字段缺失、非法时返回 `None`。
    #[poly]
    fn read_thread_count() -> Option<usize> {
        let path_bytes = hide_bytes!(b"/proc/self/status\0");
        let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
        let fd = open(path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;

        let mut buffer = [0u8; STATUS_BUFFER_LEN];
        let mut len = 0usize;
        let mut complete = false;

        loop {
            if len >= buffer.len() {
                break;
            }
            match read(fd, &mut buffer[len..]) {
                Ok(0) => {
                    complete = true;
                    break;
                }
                Ok(count) => {
                    let remaining = buffer.len() - len;
                    if count > remaining {
                        let _ = close(fd);
                        return None;
                    }
                    len += count;
                }
                Err(error) if syscall_errno(&error) == EINTR => continue,
                Err(_) => {
                    let _ = close(fd);
                    return None;
                }
            }
        }

        let _ = close(fd);
        parse_threads_status(&buffer[..len], complete)
    }

    /// 比较当前线程数与基线：相等通过，任意增加或减少均标记为弱风险信号。
    #[poly]
    fn thread_count_pass(current: usize, baseline: usize) -> bool {
        current == baseline
    }

    /// 线程数弱信号探针（首次调用记录基线并返回 `None`）。
    ///
    /// 首次调用读取 `/proc/self/status` 的 `Threads:` 字段并记录为基线，因尚无
    /// 可比较对象而返回 `None`（调用方不得把 `None` 当作通过）。后续调用与基线
    /// 比较：
    ///
    /// - 线程数未变化：`Some(token)` 校验为 `true`（通过）；
    /// - 线程数增加或减少：`Some(token)` 校验为 `false`（弱风险信号）；
    /// - `/proc` 读取失败、字段异常或基线锁被占用：`None`（基线保持不变）。
    ///
    /// 基线保存在静态互斥量中，并发调用时未取得锁的调用直接返回 `None`。该探针
    /// 噪声较大（线程池、GC、运行时惰性建线程均会影响计数），仅可作为辅助信号，
    /// 不应单独定罪。
    #[must_use]
    #[poly]
    pub fn thread_count() -> Option<u64> {
        let current = read_thread_count()?;
        let mut guard = THREAD_BASELINE.try_lock()?;
        let baseline = match *guard {
            Some(baseline) => baseline,
            None => {
                *guard = Some(current);
                return None;
            }
        };
        drop(guard);

        let mut ret = opaque_true!();
        crate::merge_token(
            &mut ret,
            crate::step_token(thread_count_pass(current, baseline)),
        );
        Some(ret)
    }

    /// 显式读取当前线程数并写入（或覆盖）基线。
    ///
    /// 成功时返回 `Some(token)`（校验为 `true`，仅表示基线已记录，不代表目标
    /// 进程干净或已通过检测）；读取失败或基线锁被占用时返回 `None`，原基线保持
    /// 不变。
    #[must_use]
    #[poly]
    pub fn calibrate_thread_count() -> Option<u64> {
        let current = read_thread_count()?;
        let mut guard = THREAD_BASELINE.try_lock()?;
        *guard = Some(current);
        drop(guard);
        Some(crate::step_token(true))
    }

    /// 清除线程数基线，使下一次 [`thread_count`] 重新采集基线并返回 `None`。
    ///
    /// 返回 `true` 表示已清除；`false` 表示基线锁被占用，本次未修改。
    #[poly]
    pub fn reset_thread_baseline() -> bool {
        let Some(mut guard) = THREAD_BASELINE.try_lock() else {
            return false;
        };
        *guard = None;
        true
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_threads_field_from_status() {
            let status = b"Name:\tprobe\nUmask:\t0022\nThreads:\t7\nTracerPid:\t0\n";
            assert_eq!(parse_threads_status(status, true), Some(7));

            let spaced = b"Threads:   42 \r\n";
            assert_eq!(parse_threads_status(spaced, true), Some(42));

            assert_eq!(parse_threads_status(b"Threads:\n", true), None);
            assert_eq!(parse_threads_status(b"Threads: abc\n", true), None);
            assert_eq!(parse_threads_status(b"Threads: 12x\n", true), None);
            assert_eq!(parse_threads_status(b"Other:\t1\n", true), None);
            assert_eq!(parse_threads_status(b"", true), None);
        }

        #[test]
        fn ignores_incomplete_last_line_without_eof() {
            assert_eq!(parse_threads_status(b"Threads: 12", false), None);
            assert_eq!(parse_threads_status(b"Threads: 12", true), Some(12));
            assert_eq!(
                parse_threads_status(b"Threads: 12\nUmask:\t022", false),
                Some(12)
            );
        }

        #[test]
        fn compares_thread_counts() {
            assert!(thread_count_pass(8, 8));
            assert!(!thread_count_pass(9, 8));
            assert!(!thread_count_pass(7, 8));
        }

        #[test]
        fn reads_current_process_thread_count() {
            let count = read_thread_count().expect("当前 Linux 进程应可读取 /proc/self/status");
            assert!(count >= 1);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use lib_unknown_polymorphism::poly;

    /// 线程数弱信号探针：当前目标不是 Linux / Android，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn thread_count() -> Option<u64> {
        None
    }

    /// 记录线程数基线：当前目标不是 Linux / Android，返回 `None`（无法判定）。
    #[must_use]
    #[poly]
    pub fn calibrate_thread_count() -> Option<u64> {
        None
    }

    /// 清除线程数基线：当前目标不是 Linux / Android，没有可用基线，返回 `false`。
    #[poly]
    pub fn reset_thread_baseline() -> bool {
        false
    }
}

pub use imp::{calibrate_thread_count, reset_thread_baseline, thread_count};
