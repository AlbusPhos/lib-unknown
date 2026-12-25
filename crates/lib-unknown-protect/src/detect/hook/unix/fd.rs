//! `/proc/self/fd` 痕迹扫描探针。

#![allow(dead_code)]

use lib_unknown_hide::hide_bytes;
use lib_unknown_polymorphism::poly;

/// ASCII 大小写不敏感子串匹配。
#[poly]
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 去掉 fd 符号链接目标末尾的 ` (deleted)` 后缀。
#[poly]
fn strip_deleted_suffix(target: &[u8]) -> &[u8] {
    let suffix = b" (deleted)";
    if target.ends_with(suffix) {
        &target[..target.len() - suffix.len()]
    } else {
        target
    }
}

/// 取 fd 符号链接目标 basename（去掉 ` (deleted)` 后缀后最后一个 `/` 之后）。
#[poly]
fn target_basename(target: &[u8]) -> &[u8] {
    let target = strip_deleted_suffix(target);
    match target.iter().rposition(|&byte| byte == b'/') {
        Some(index) => &target[index + 1..],
        None => target,
    }
}

/// 判断单个 fd 符号链接目标是否命中注入工具 / hook 库名称。
///
/// 仅匹配 basename 中明确的注入痕迹关键词（`frida-helper`、`frida-agent`、
/// `frida-gadget`、`frida-server`、`frida-inject`、`frida`、`gadget`、
/// `linjector`、`memfd:frida`、`gum-js`、`xposed`、`magisk`、`zygisk`、
/// `substrate` 等，ASCII 大小写不敏感）。普通的 `socket:[inode]`、
/// `pipe:[inode]`、`anon_inode:`、`/dev/null` 以及目录名含关键词的良性命
/// 路径不会命中（例如 `/home/frida_user/notes.txt` 的 basename 为
/// `notes.txt`）。
#[poly]
pub(crate) fn fd_target_is_suspicious(target: &[u8]) -> bool {
    if target.is_empty() {
        return false;
    }
    // 普通内核匿名 fd 目标不是强信号；显式排除，避免未来关键词扩展误伤。
    if target.starts_with(b"socket:")
        || target.starts_with(b"pipe:")
        || target.starts_with(b"anon_inode:")
    {
        return false;
    }
    let basename = target_basename(target);
    if basename.is_empty() {
        return false;
    }
    let keywords: [&[u8]; 14] = [
        &hide_bytes!(b"frida-helper")[..],
        &hide_bytes!(b"frida-agent")[..],
        &hide_bytes!(b"frida-gadget")[..],
        &hide_bytes!(b"frida-server")[..],
        &hide_bytes!(b"frida-inject")[..],
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"gadget")[..],
        &hide_bytes!(b"linjector")[..],
        &hide_bytes!(b"memfd:frida")[..],
        &hide_bytes!(b"gum-js")[..],
        &hide_bytes!(b"xposed")[..],
        &hide_bytes!(b"magisk")[..],
        &hide_bytes!(b"zygisk")[..],
        &hide_bytes!(b"substrate")[..],
    ];
    keywords
        .iter()
        .any(|keyword| contains_ignore_ascii_case(basename, keyword))
}

/// 对一组 fd 符号链接目标执行纯解析判定：任一命中可疑关键词即返回 `true`。
#[poly]
pub(crate) fn any_fd_target_suspicious(targets: &[&[u8]]) -> bool {
    targets.iter().any(|target| fd_target_is_suspicious(target))
}

/// 支持 `lib-unknown-sys` Unix 文件系统封装的目标平台条件（与 procfs 一致）。
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod imp {
    use super::fd_target_is_suspicious;
    use core::ffi::CStr;
    use lib_unknown_errors::ErrType;
    use lib_unknown_polymorphism::poly;
    use lib_unknown_sys::fs;
    use lib_unknown_sys::os::unix::abi::AT_FDCWD;
    use lib_unknown_sys::os::unix::fs::readlinkat;

    /// `EINTR`：读取被信号打断时的 errno。
    const EINTR: isize = 4;

    /// `ENOENT`：条目在枚举与 readlink 之间被关闭（fd 已消失）时的 errno。
    const ENOENT: isize = 2;

    /// 单次 fd 符号链接读取结果。
    enum LinkRead {
        /// 成功，返回字节数。
        Found(usize),
        /// 对应 fd 在枚举后已被关闭（ENOENT），可安全跳过。
        Gone,
        /// 其它错误，无法判定。
        Failed,
    }

    /// 读取单个 fd 符号链接目标并区分「已关闭」与其它错误；`EINTR` 重试。
    #[poly]
    fn readlink_entry(path: &CStr, buf: &mut [u8]) -> LinkRead {
        loop {
            match readlinkat(AT_FDCWD, path, buf) {
                Ok(len) => return LinkRead::Found(len),
                Err(error) => match error.err_type() {
                    ErrType::SysCallRet(EINTR) => continue,
                    ErrType::SysCallRet(ENOENT) => return LinkRead::Gone,
                    _ => return LinkRead::Failed,
                },
            }
        }
    }

    /// 扫描 `/proc/self/fd` 下所有文件描述符的符号链接目标。
    ///
    /// 打开目录或枚举过程中出错、条目名异常、`readlink` 失败/可能被截断时返回
    /// `None`（无法判定）；枚举期间被其他线程关闭的 fd（`ENOENT`）跳过，发现
    /// 可疑目标立即返回 `Some(step_token(false))`。
    #[poly]
    pub(super) fn probe() -> Option<u64> {
        let mut entries = fs::read_dir(c"/proc/self/fd").ok()?;
        let prefix = b"/proc/self/fd/";
        while let Some(entry) = entries.next() {
            let entry = entry.ok()?;
            let name = entry.file_name().to_bytes();
            // /proc/self/fd 仅包含十进制 fd 编号；异常条目无法可靠枚举。
            if name.is_empty() || name.len() > 20 || !name.iter().all(|&byte| byte.is_ascii_digit())
            {
                return None;
            }
            let mut path = [0u8; 64];
            let path_len = prefix.len() + name.len();
            if path_len + 1 > path.len() {
                return None;
            }
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..path_len].copy_from_slice(name);
            path[path_len] = 0;
            let c_path = CStr::from_bytes_with_nul(&path[..=path_len]).ok()?;
            let mut target = [0u8; 1024];
            let len = match readlink_entry(c_path, &mut target) {
                LinkRead::Found(len) => len,
                LinkRead::Gone => continue,
                LinkRead::Failed => return None,
            };
            if len >= target.len() {
                // 缓冲区不足、目标可能截断：无法可靠判定。
                return None;
            }
            if fd_target_is_suspicious(&target[..len]) {
                return Some(crate::step_token(false));
            }
        }
        Some(crate::step_token(true))
    }
}

/// 扫描 `/proc/self/fd` 中的注入工具 / hook 痕迹。
///
/// 枚举当前进程所有文件描述符并读取 `/proc/self/fd/<n>` 符号链接目标，仅匹配
/// basename 中明确的关键词（`frida-helper`、`frida-agent`、`frida-gadget`、
/// `frida-server`、`frida-inject`、`frida`、`gadget`、`linjector`、
/// `memfd:frida`、`gum-js`、`xposed`、`magisk`、`zygisk`、`substrate` 等，
/// ASCII 大小写不敏感，兼容 ` (deleted)` 后缀）。普通 `socket:[inode]`、
/// `pipe:[inode]`、`anon_inode:`、`/dev/null` 以及目录名含关键词的良性路径
/// 不视为风险。
///
/// 返回 `Some(token)`：校验为 `true` 表示未发现可疑 fd 目标（通过），`false`
/// 表示命中风险。目录打开失败、枚举条目出错、`readlink` 失败或目标可能被截断
/// 时返回 `None`（无法判定），不会返回通过令牌；非 Unix 或缺少 sys 支持的
/// 目标平台同样返回 `None`。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn fd() -> Option<u64> {
    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    {
        imp::probe()
    }
    #[cfg(not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use lib_unknown_opaque::verify;

    #[test]
    fn fd_target_keywords_match_specific_names() {
        let suspicious: [&[u8]; 12] = [
            b"/data/local/tmp/frida-agent.so",
            b"/tmp/frida-helper-32",
            b"memfd:frida-agent (deleted)",
            b"/tmp/libfrida-gadget.so (deleted)",
            b"/data/local/tmp/linjector",
            b"/tmp/libgum-js.so",
            b"/tmp/gadget.so",
            b"/system/lib64/libxposed.so",
            b"/sbin/magisk",
            b"/data/zygisk.so",
            b"/tmp/libsubstrate.so",
            b"/home/frida_user/apps/evil/frida",
        ];
        for target in suspicious {
            assert!(
                fd_target_is_suspicious(target),
                "expected suspicious fd target: {:?}",
                String::from_utf8_lossy(target)
            );
        }
    }

    #[test]
    fn fd_target_ignores_benign_and_directory_only_matches() {
        let benign: [&[u8]; 9] = [
            b"socket:[12345]",
            b"pipe:[67890]",
            b"anon_inode:[eventpoll]",
            b"/dev/null",
            b"/proc/123/fd",
            b"/home/frida_user/notes.txt",
            b"/tmp/not-a-hook/app.so",
            b"/usr/lib/libm.so.6",
            b"",
        ];
        for target in benign {
            assert!(
                !fd_target_is_suspicious(target),
                "unexpected suspicious fd target: {:?}",
                String::from_utf8_lossy(target)
            );
        }
        assert!(!any_fd_target_suspicious(&[
            b"socket:[1]",
            b"/home/frida_user/notes.txt",
        ]));
        assert!(any_fd_target_suspicious(&[
            b"socket:[1]",
            b"/data/local/tmp/libgadget.so",
        ]));
    }

    #[test]
    fn fd_probe_returns_verifiable_token_when_decidable() {
        if let Some(token) = fd() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn fd_probe_enumerates_proc_self_fd_on_linux() {
        let token = fd().expect("enumerate /proc/self/fd");
        assert!(verify(token).is_ok());
    }
}
