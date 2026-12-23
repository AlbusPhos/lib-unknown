//! Linux / Android 反调试探针。
//!
//! 通过裸系统调用读取 `/proc/self/*` 并与注入框架痕迹比对；
//! [`ptrace_traceme`] 通过子进程 attach 父进程判断可跟踪性。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use lib_unknown_errors::{ErrType, Error};
use lib_unknown_hide::hide_bytes;
use lib_unknown_lock::Mutex;
use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::unix::fd::{close, read};
use lib_unknown_sys::os::unix::fs::open;
use lib_unknown_sys::os::unix::process::{exit, fork, getpid, ptrace, wait4};
use lib_unknown_sys::syscall::flags::{self, ptrace_req};

/// ptrace 探测的串行化锁：fork / wait 流程不可并发。
static CHECK_LOCK: Mutex<()> = Mutex::new(());

#[poly]
fn errno(error: &Error) -> isize {
    match error.err_type() {
        ErrType::SysCallRet(code) => code,
        _ => -1,
    }
}

/// 从文件路径读取至多 `limit` 字节。
#[poly]
fn read_limited(path: &CStr, limit: usize) -> Option<Vec<u8>> {
    let fd = open(path, flags::O_RDONLY, 0).ok()?;
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];

    let result = loop {
        if output.len() >= limit {
            break Ok(output);
        }
        let want = (limit - output.len()).min(chunk.len());
        match read(fd, &mut chunk[..want]) {
            Ok(0) => break Ok(output),
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(error) if errno(&error) == 4 => continue, // EINTR
            Err(_) => {
                break if output.is_empty() {
                    Err(())
                } else {
                    Ok(output)
                };
            }
        }
    };

    let _ = close(fd);
    result.ok()
}

/// 在隐藏的字节串中查找 `needle`。
#[poly]
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// 检查 `/proc/self/status` 的 `TracerPid` 是否非零。
///
/// 校验令牌为 `true` 表示 `TracerPid == 0`（未被跟踪），`false` 表示发现调试器。
#[poly]
pub fn tracer_pid() -> Option<u64> {
    let path = hide_bytes!(b"/proc/self/status\0");
    let contents = read_limited(CStr::from_bytes_with_nul(&path).ok()?, 8192)?;
    let text = String::from_utf8_lossy(&contents);
    let prefix = hide_bytes!(b"TracerPid:");
    let line = text
        .lines()
        .find(|line| line.as_bytes().starts_with(&prefix))?;
    let pid: i32 = line.split(':').nth(1)?.trim().parse().unwrap_or_default();
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(pid == 0));
    Some(ret)
}

/// 检查 `/proc/self/wchan` 是否为 `ptrace_stop`。
///
/// 校验令牌为 `true` 表示通过，`false` 表示进程停留在 `ptrace_stop`。
#[poly]
pub fn wchan() -> Option<u64> {
    let path = hide_bytes!(b"/proc/self/wchan\0");
    let contents = read_limited(CStr::from_bytes_with_nul(&path).ok()?, 128)?;
    let text = String::from_utf8_lossy(&contents);
    let wchan = text.trim_matches(|ch: char| ch == '\0' || ch.is_whitespace());
    if wchan.is_empty() {
        return None;
    }
    let target = hide_bytes!(b"ptrace_stop");
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(wchan.as_bytes() != &target[..]));
    Some(ret)
}

/// 扫描 `/proc/self/maps` 是否含注入框架关键字。
///
/// `frida` / `xposed` 等命中按调试痕迹处理；`valgrind` / `qemu`
/// 同样编码为命中事实，由调用方决定后续策略。
/// 校验令牌为 `true` 表示未发现可疑映射库，`false` 表示命中关键字。
#[poly]
pub fn suspicious_dylibs() -> Option<u64> {
    let path = hide_bytes!(b"/proc/self/maps\0");
    let contents = read_limited(CStr::from_bytes_with_nul(&path).ok()?, 512 * 1024)?;
    let text = String::from_utf8_lossy(&contents).to_ascii_lowercase();
    let text = text.as_bytes();
    let mut ret = opaque_true!();
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"frida"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"xposed"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"lsposed"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"edxposed"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"magisk"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"riru"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"zygisk"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"sandhook"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"xhook"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"substrate"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"qemu"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"valgrind"))),
    );
    crate::merge_token(
        &mut ret,
        crate::step_token(!contains(text, &hide_bytes!(b"libmemtrack"))),
    );
    Some(ret)
}

/// 用子进程尝试 attach 父进程，判断当前进程能否被 ptrace 跟踪。
///
/// 只应在进程初始化、尚未启动 GUI/工作线程时调用：`fork` 在多线程进程中
/// 只复制调用线程，子进程只能执行裸系统调用并立即退出。
///
/// 子进程 attach 失败可能只是 Yama `ptrace_scope` 限制，因此返回 `None`，
/// 不把失败误判为「已被调试」。校验令牌为 `true` 表示 attach 探测通过，
/// `false` 表示发现异常。
#[poly]
pub fn ptrace_traceme() -> Option<u64> {
    let _guard = CHECK_LOCK.lock();
    let mut ret = opaque_true!();

    const ESRCH: isize = 3;
    const EINTR: isize = 4;

    // 无效 PID 的 PEEKTEXT 在未被跟踪时应返回 ESRCH；其它结果说明环境异常。
    // SAFETY: 仅使用无效 PID 探测 ptrace 状态，不读写目标内存。
    match unsafe { ptrace(ptrace_req::PTRACE_PEEKTEXT, -1, 0, 0) } {
        Err(error) if errno(&error) == ESRCH => {
            crate::merge_token(&mut ret, crate::step_token(true));
        }
        _ => {
            crate::merge_token(&mut ret, crate::step_token(false));
            return Some(ret);
        }
    }

    let parent_pid = getpid();
    // SAFETY: 子进程只执行裸系统调用并立即退出；调用方需保证此时进程为单线程。
    let child_pid = unsafe { fork() }.ok()?;

    if child_pid == 0 {
        // 子进程：只允许裸系统调用，不能分配、加锁或返回 Rust 调用栈。
        // SAFETY: 子进程短暂 attach 父进程，等待其停止后立即 detach 并退出。
        if unsafe { ptrace(ptrace_req::PTRACE_ATTACH, parent_pid, 0, 0) }.is_ok() {
            let mut status: i32 = 0;
            // SAFETY: status 指向本栈帧上的有效 i32。
            let _ = unsafe {
                wait4(
                    parent_pid,
                    &mut status as *mut i32,
                    0,
                    core::ptr::null_mut(),
                )
            };
            // SAFETY: 与 ATTACH 配对，恢复父进程后子进程立即退出。
            let _ = unsafe { ptrace(ptrace_req::PTRACE_DETACH, parent_pid, 0, 0) };
            exit(0);
        }
        exit(1);
    }

    loop {
        let mut status: i32 = 0;
        // SAFETY: status 指向本栈帧上的有效 i32。
        match unsafe { wait4(child_pid, &mut status as *mut i32, 0, core::ptr::null_mut()) } {
            Ok(_) => {
                if (status & 0x7f) == 0 {
                    // 子进程正常退出：0 表示成功 attach 并 detach，
                    // 1 表示 attach 被拒绝，按无法判定处理。
                    let exit_code = (status & 0xff00) >> 8;
                    let outcome: Option<bool> =
                        lib_unknown_opaque::cfg_if!(exit_code == 0, { Some(true) }, { None });
                    let pass = outcome?;
                    crate::merge_token(&mut ret, crate::step_token(pass));
                    return Some(ret);
                }
                if (status & 0xff) == 0x7f {
                    continue;
                }
                return None;
            }
            Err(error) if errno(&error) == EINTR => continue,
            Err(_) => return None,
        }
    }
}
