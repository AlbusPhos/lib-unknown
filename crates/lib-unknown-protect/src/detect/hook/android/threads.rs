//! 线程名弱信号（`/proc/self/task/*/comm`）。
//!
//! 旧版本 Frida 等注入框架曾在线程名中留下 `gum-js-loop` / `gmain` /
//! `gdbus` / `pool-frida` 等痕迹；新版本（Frida 17.32 起）会伪装为宿主线程名，
//! 因此本探针只作为低置信辅助信号，**不进入默认聚合**，也不能单独据此判定
//! 未注入。

use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_hide::hide_bytes;

/// 单次探针最多检查的线程数。
const MAX_TASKS: usize = 4096;

/// `/proc/self/task/<tid>/comm` 读取上限：内核线程名上限为 16 字节，留出余量。
const COMM_LIMIT: usize = 64;

/// 线程名是否命中已知旧版注入框架弱特征。
///
/// 匹配 `gum-js-loop`、`pool-frida`、`gmain`、`gdbus`、`frida`、`linjector`
/// 等历史线程名；其中 `gmain` / `gdbus` 同样可能出现在使用 GLib 的正常应用，
/// 调用方需按弱信号处理。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn suspicious_thread_name(name: &str) -> bool {
    let trimmed = name.trim_matches(|ch: char| ch.is_ascii_whitespace() || ch == '\0');
    let bytes = trimmed.as_bytes();
    let needles: [&[u8]; 8] = [
        &hide_bytes!(b"gum-js-loop")[..],
        &hide_bytes!(b"pool-frida")[..],
        &hide_bytes!(b"gmain")[..],
        &hide_bytes!(b"gdbus")[..],
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"linjector")[..],
        &hide_bytes!(b"gadget")[..],
        &hide_bytes!(b"shadowhook")[..],
    ];
    needles.iter().any(|needle| {
        !needle.is_empty()
            && needle.len() <= bytes.len()
            && bytes
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle))
    })
}

/// 纯函数：根据一组线程名判断是否命中弱信号。
///
/// # Panics
///
/// 本函数不 panic。
#[lib_unknown_polymorphism::poly]
pub fn has_suspicious_thread_name<'a, I>(names: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    names.into_iter().any(suspicious_thread_name)
}

/// 读取 `/proc/self/task/*/comm` 检测旧版注入框架线程名。
///
/// 弱信号，不进入 [`check`](super::check) 默认聚合。仅 Linux / Android 目标
/// 执行真实读取，其它目标返回 `None`。无法读取任务目录、存在读取失败或线程
/// 数超过上限且未命中时返回 `None`（无法判定）；完全没有可读线程名时同样
/// 返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[lib_unknown_polymorphism::poly]
pub fn thread_names() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        runtime::thread_names()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime {
    use super::super::sys;
    use super::*;

    /// 遍历 `/proc/self/task` 读取 `comm`。
    #[lib_unknown_polymorphism::poly]
    pub(super) fn thread_names() -> Option<u64> {
        let root = hide_bytes!(b"/proc/self/task\0");
        let root_path = CStr::from_bytes_with_nul(&root).ok()?;
        let mut entries = lib_unknown_sys::fs::read_dir(root_path).ok()?;
        let prefix = hide_bytes!(b"/proc/self/task/");
        let suffix = hide_bytes!(b"/comm\0");

        let mut complete = true;
        let mut readable = 0usize;
        let mut scanned = 0usize;
        loop {
            let entry = match entries.next() {
                None => break,
                Some(Ok(entry)) => entry,
                Some(Err(_)) => {
                    complete = false;
                    break;
                }
            };
            let name = entry.file_name().to_bytes();
            if name.is_empty() || !name.iter().all(u8::is_ascii_digit) {
                continue;
            }
            if scanned >= MAX_TASKS {
                complete = false;
                break;
            }
            scanned += 1;

            let mut path = Vec::with_capacity(prefix.len() + name.len() + suffix.len());
            path.extend_from_slice(&prefix);
            path.extend_from_slice(name);
            path.extend_from_slice(&suffix);
            let Some(c_path) = CStr::from_bytes_with_nul(&path).ok() else {
                complete = false;
                continue;
            };
            match sys::read_limited(c_path, COMM_LIMIT) {
                Some(read) if !read.bytes.is_empty() => {
                    readable += 1;
                    if let Ok(text) = core::str::from_utf8(&read.bytes) {
                        if suspicious_thread_name(text) {
                            return Some(crate::step_token(false));
                        }
                    } else {
                        // 非 UTF-8 线程名无法可靠比较，按无法完整判定处理。
                        complete = false;
                    }
                }
                _ => {
                    // 线程可能刚退出，也可能被权限限制读取；无法据此通过。
                    complete = false;
                }
            }
        }
        if readable == 0 || !complete {
            None
        } else {
            Some(crate::step_token(true))
        }
    }

    /// 供小范围路径拼接测试使用的辅助（不对外导出）。
    #[cfg(test)]
    pub(super) fn comm_path(tid: &[u8]) -> Option<Vec<u8>> {
        let prefix = hide_bytes!(b"/proc/self/task/");
        let suffix = hide_bytes!(b"/comm");
        let mut path = Vec::with_capacity(prefix.len() + tid.len() + suffix.len() + 1);
        path.extend_from_slice(&prefix);
        path.extend_from_slice(tid);
        path.extend_from_slice(&suffix);
        path.push(0);
        Some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_frida_and_injector_thread_names_match() {
        assert!(suspicious_thread_name("gum-js-loop"));
        assert!(suspicious_thread_name("pool-frida"));
        assert!(suspicious_thread_name("gmain"));
        assert!(suspicious_thread_name("gdbus"));
        assert!(suspicious_thread_name("linjector"));
        assert!(suspicious_thread_name("Gum-JS-Loop\n"));
    }

    #[test]
    fn ordinary_thread_names_do_not_match() {
        assert!(!suspicious_thread_name("main"));
        assert!(!suspicious_thread_name("RenderThread"));
        assert!(!suspicious_thread_name("Binder:1234_1"));
        assert!(!suspicious_thread_name(""));
    }

    #[test]
    fn thread_name_collection_checks_any_match() {
        assert!(has_suspicious_thread_name(["main", "gum-js-loop"]));
        assert!(!has_suspicious_thread_name(["main", "Binder:1_2"]));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn comm_path_is_nul_terminated() {
        let path = runtime::comm_path(b"1234").unwrap();
        assert_eq!(path.last(), Some(&0));
        let c = CStr::from_bytes_with_nul(&path).unwrap();
        assert_eq!(c.to_str().unwrap(), "/proc/self/task/1234/comm");
    }
}
