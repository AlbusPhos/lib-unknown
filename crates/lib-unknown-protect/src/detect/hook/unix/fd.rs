// SPDX-License-Identifier: MPL-2.0

//! `/proc/self/fd` 痕迹扫描探针。

#![allow(dead_code)]

use lib_unknown_hide::hide_bytes_lazy;
use lib_unknown_polymorphism::poly;

use crate::detect::util::contains_ignore_ascii_case;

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
    hide_bytes_lazy!(
        static KW_FRIDA_HELPER = b"frida-helper";
    );
    hide_bytes_lazy!(
        static KW_FRIDA_AGENT = b"frida-agent";
    );
    hide_bytes_lazy!(
        static KW_FRIDA_GADGET = b"frida-gadget";
    );
    hide_bytes_lazy!(
        static KW_FRIDA_SERVER = b"frida-server";
    );
    hide_bytes_lazy!(
        static KW_FRIDA_INJECT = b"frida-inject";
    );
    hide_bytes_lazy!(
        static KW_FRIDA = b"frida";
    );
    hide_bytes_lazy!(
        static KW_GADGET = b"gadget";
    );
    hide_bytes_lazy!(
        static KW_LINJECTOR = b"linjector";
    );
    hide_bytes_lazy!(
        static KW_MEMFD_FRIDA = b"memfd:frida";
    );
    hide_bytes_lazy!(
        static KW_GUM_JS = b"gum-js";
    );
    hide_bytes_lazy!(
        static KW_XPOSED = b"xposed";
    );
    hide_bytes_lazy!(
        static KW_MAGISK = b"magisk";
    );
    hide_bytes_lazy!(
        static KW_ZYGISK = b"zygisk";
    );
    hide_bytes_lazy!(
        static KW_SUBSTRATE = b"substrate";
    );
    let keywords: [&[u8]; 14] = [
        &KW_FRIDA_HELPER[..],
        &KW_FRIDA_AGENT[..],
        &KW_FRIDA_GADGET[..],
        &KW_FRIDA_SERVER[..],
        &KW_FRIDA_INJECT[..],
        &KW_FRIDA[..],
        &KW_GADGET[..],
        &KW_LINJECTOR[..],
        &KW_MEMFD_FRIDA[..],
        &KW_GUM_JS[..],
        &KW_XPOSED[..],
        &KW_MAGISK[..],
        &KW_ZYGISK[..],
        &KW_SUBSTRATE[..],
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
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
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
        let mut retries = 0usize;
        loop {
            match readlinkat(AT_FDCWD, path, buf) {
                Ok(len) => return LinkRead::Found(len),
                Err(error) => match error.err_type() {
                    ErrType::SysCallRet(EINTR) if retries < 16 => {
                        retries += 1;
                        continue;
                    }
                    ErrType::SysCallRet(ENOENT) => return LinkRead::Gone,
                    _ => return LinkRead::Failed,
                },
            }
        }
    }

    /// 扫描 `/proc/self/fd` 下所有文件描述符的符号链接目标。
    ///
    /// 核心目录不可读/枚举出错/条目名异常/超过条目上限按风险编码；
    /// 单个 fd 的 `readlink` 失败或目标截断记入不可判定（无风险时返回 `None`）；
    /// 枚举期间被其他线程关闭的 fd（`ENOENT`）跳过，发现可疑目标立即返回风险。
    #[poly]
    pub(super) fn probe() -> Option<u64> {
        use super::super::super::contracts::ScanState;
        use crate::scores::{HOOK_UNIX_FD, TRUNCATED_SCORE};

        const MAX_FD_ENTRIES: usize = 65_536;

        let mut state = ScanState::new();
        let Ok(mut entries) = fs::read_dir(c"/proc/self/fd") else {
            state.record_truncated();
            return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
        };
        let prefix = b"/proc/self/fd/";
        let mut count = 0usize;
        while let Some(entry) = entries.next() {
            let Ok(entry) = entry else {
                state.record_truncated();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            };
            count = count.saturating_add(1);
            if count > MAX_FD_ENTRIES {
                state.record_truncated();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            }
            let name = entry.file_name().to_bytes();
            // /proc/self/fd 仅包含十进制 fd 编号；异常条目视为核心视图畸形。
            if name.is_empty() || name.len() > 20 || !name.iter().all(|&byte| byte.is_ascii_digit())
            {
                state.record_truncated();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            }
            let mut path = [0u8; 64];
            let path_len = prefix.len() + name.len();
            if path_len + 1 > path.len() {
                state.record_truncated();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            }
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..path_len].copy_from_slice(name);
            path[path_len] = 0;
            let Some(c_path) = CStr::from_bytes_with_nul(&path[..=path_len]).ok() else {
                state.record_truncated();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            };
            let mut target = [0u8; 1024];
            let len = match readlink_entry(c_path, &mut target) {
                LinkRead::Found(len) => len,
                LinkRead::Gone => continue,
                LinkRead::Failed => {
                    state.record_undecidable();
                    continue;
                }
            };
            if len >= target.len() {
                state.record_undecidable();
                continue;
            }
            state.record_examined();
            if fd_target_is_suspicious(&target[..len]) {
                state.record_risk();
                return state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE);
            }
        }
        state.finish(HOOK_UNIX_FD, TRUNCATED_SCORE)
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
/// 表示命中风险或核心 `/proc/self/fd` 视图不可读、枚举出错、条目畸形/超限。
/// 单个 fd 的 `readlink` 失败或目标可能被截断按不可判定计：其余 fd 已检查
/// 且无风险时返回 `None`，不会返回通过令牌。仅 Linux / Android 受支持架构
/// 编译。
///
/// # Panics
///
/// 本函数不 panic。
#[must_use]
#[poly]
pub fn fd() -> Option<u64> {
    imp::probe()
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
    // [SMOKE] 仅验证探针可调用且令牌可校验，不验证检测语义；真实判定由 examples/report.rs 人工对比。
    fn smoke_fd_probe_returns_verifiable_token() {
        if let Some(token) = fd() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    // [SMOKE] 仅验证当前主机可判定且未误报，不代表检出能力；真实判定由 examples/report.rs 人工对比。
    fn smoke_host_fd_probe_enumerates_proc_self_fd_on_linux() {
        let token = fd().expect("enumerate /proc/self/fd");
        assert!(verify(token).is_ok());
    }
}
