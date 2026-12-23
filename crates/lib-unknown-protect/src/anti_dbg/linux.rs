//! Linux / Android 反调试探针。
//!
//! 通过裸系统调用读取 `/proc/self/*` 并与注入框架痕迹比对；
//! [`ptrace_traceme`] 通过子进程 seize 父进程判断可跟踪性。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。
//!
//! [`ptrace_traceme`] 会 fork 子进程并要求单线程启动阶段，因此不参与
//! [`check`](crate::anti_dbg::check) 的默认聚合，只能单独调用。聚合函数
//! `check` 本身在没有可判定探针时也返回 `None`，调用方不应把 `None`
//! 当作「检查通过」。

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
use lib_unknown_sys::syscall::{constants, syscall0, syscall2};

/// ptrace 探测的串行化锁：fork / wait 流程不可并发。
///
/// 以非阻塞方式获取：锁已被占用（并发调用或信号处理函数重入）时直接返回
/// `None`（无法判定），不空转等待。
static CHECK_LOCK: Mutex<()> = Mutex::new(());

/// `PTRACE_SEIZE` 请求号：在不停止 tracee 的前提下建立跟踪关系。
///
/// `lib-unknown-sys` 的 [`ptrace_req`] 尚未导出该请求号，故在此本地定义；
/// 数值来自 Linux `ptrace(2)` 的稳定 ABI。
const PTRACE_SEIZE: usize = 0x4206;

/// `WNOHANG`：`wait4` 的非阻塞选项。
const WNOHANG: usize = 1;

/// `SIGKILL`：等待超时后强制终止 fork 出的子进程。
const SIGKILL: usize = 9;

/// `ESRCH`：目标进程或子进程不存在。
const ESRCH: isize = 3;

/// `EINTR`：系统调用被信号打断。
const EINTR: isize = 4;

/// `ECHILD`：没有可等待的子进程（已被其他代码回收）。
const ECHILD: isize = 10;

/// 父进程等待子进程的最大轮询次数。
///
/// 每次轮询之间调用 `sched_yield` 让出时间片；正常情况下子进程只执行一次
/// `ptrace` 与 `exit`，会在最初几次轮询内结束。
const WAIT_ATTEMPTS: usize = 10_000;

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
            Err(error) if errno(&error) == EINTR => continue,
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

/// 解析 `/proc/self/status` 风格文本中首个以 `prefix` 开头的行的数值。
///
/// 行缺失或数值格式异常时返回 `None`（无法判定），绝不静默按 0 处理。
#[poly]
fn status_number(contents: &[u8], prefix: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(contents);
    let line = text
        .lines()
        .find(|line| line.as_bytes().starts_with(prefix))?;
    line.split(':').nth(1)?.trim().parse().ok()
}

/// 检查 `/proc/self/status` 的 `TracerPid` 是否非零。
///
/// 校验令牌为 `true` 表示 `TracerPid == 0`（未被跟踪），`false` 表示发现调试器。
/// `TracerPid` 行缺失或数值格式异常时返回 `None`（无法判定），不会按未跟踪处理。
#[poly]
pub fn tracer_pid() -> Option<u64> {
    let path = hide_bytes!(b"/proc/self/status\0");
    let contents = read_limited(CStr::from_bytes_with_nul(&path).ok()?, 8192)?;
    let prefix = hide_bytes!(b"TracerPid:");
    let pid = status_number(&contents, &prefix)?;
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(pid == 0));
    Some(ret)
}

/// 读取 `/proc/self/status` 的 `Threads:` 线程计数。
///
/// 行缺失或解析失败时返回 `None`（无法确认单线程）。
#[poly]
fn thread_count() -> Option<usize> {
    let path = hide_bytes!(b"/proc/self/status\0");
    let contents = read_limited(CStr::from_bytes_with_nul(&path).ok()?, 8192)?;
    let prefix = hide_bytes!(b"Threads:");
    usize::try_from(status_number(&contents, &prefix)?).ok()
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

/// 用子进程尝试 seize 父进程，判断当前进程能否被 ptrace 跟踪。
///
/// 只应在进程初始化、尚未启动其它线程时调用：`fork` 在多线程进程中只复制
/// 调用线程，子进程只能执行裸系统调用并立即退出。函数在运行时读取
/// `/proc/self/status` 的 `Threads:` 计数，多线程或无法确认单线程时返回
/// `None`；内部锁已被占用（并发调用或信号处理函数重入）时同样返回 `None`，
/// 不空转等待。
///
/// 子进程用 `PTRACE_SEIZE` 建立跟踪关系后立即退出：`SEIZE` 不停止 tracee，
/// 内核又会在 tracer 退出时自动解除跟踪，因此父进程从不进入 ptrace-stop，
/// 不存在「子进程在 detach 前崩溃导致父进程永久停住」的窗口，也无需
/// `PTRACE_INTERRUPT` / `PTRACE_DETACH`。
///
/// 子进程 seize 失败可能只是 Yama `ptrace_scope` 限制，因此返回 `None`，
/// 不把失败误判为「已被调试」。父进程以 `WNOHANG` 轮询等待子进程并设有
/// 上限，超时后发送 `SIGKILL` 并阻塞回收，任何路径都不会遗留僵尸进程。
/// 校验令牌为 `true` 表示 seize 探测通过，`false` 表示明确的异常结论。
///
/// 本探针不在 [`check`](crate::anti_dbg::check) 的默认聚合中，需要单独调用。
///
/// # 前置条件
///
/// - 单线程（函数会自行确认，不满足时返回 `None`）；
/// - 建议在启动阶段调用，避免与其他创建子进程或安装 `SIGCHLD` 处理器的
///   代码并发。
///
/// # Panics
///
/// 本函数不 panic；所有无法判定的情况都返回 `None`。
#[poly]
pub fn ptrace_traceme() -> Option<u64> {
    let _guard = CHECK_LOCK.try_lock()?;
    let mut ret = opaque_true!();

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

    // 多线程进程中 fork 只复制调用线程；无法确认单线程时不做判定。
    if thread_count()? > 1 {
        return None;
    }

    let parent_pid = getpid();
    // SAFETY: 子进程只执行一次 ptrace 与 exit 裸系统调用；调用前已确认单线程。
    let child_pid = unsafe { fork() }.ok()?;

    if child_pid == 0 {
        // 子进程：只允许裸系统调用，不能分配、加锁或返回 Rust 调用栈。
        // SAFETY: SEIZE 不读写目标内存，只建立跟踪关系；子进程随即退出，
        // 内核在 tracer 退出时自动解除跟踪，父进程不会被停下。
        let seized = unsafe { ptrace(PTRACE_SEIZE, parent_pid, 0, 0) }.is_ok();
        exit(if seized { 0 } else { 1 });
    }

    let mut status: i32 = 0;
    let mut reaped = false;
    let mut needs_reap = true;
    for _ in 0..WAIT_ATTEMPTS {
        // SAFETY: status 指向本栈帧上的有效 i32。
        match unsafe {
            wait4(
                child_pid,
                &mut status as *mut i32,
                WNOHANG,
                core::ptr::null_mut(),
            )
        } {
            Ok(0) => {
                // 子进程尚未结束：让出时间片后重试。
                // SAFETY: SCHED_YIELD 为合法调用号，无参数。
                let _ = unsafe { syscall0(constants::SCHED_YIELD) };
            }
            Ok(_) => {
                if (status & 0x7f) == 0x7f {
                    // 停止状态（例如被外部信号暂停）不算结束，继续等待。
                    continue;
                }
                reaped = true;
                break;
            }
            Err(error) if errno(&error) == EINTR => continue,
            Err(error) => {
                if matches!(errno(&error), ESRCH | ECHILD) {
                    // 子进程已被外部（例如 SIGCHLD 处理器）回收，
                    // 不能再按该 PID 发送信号。
                    needs_reap = false;
                }
                break;
            }
        }
    }

    if !reaped {
        if needs_reap {
            // 超时或等待失败：强制终止并阻塞回收，确保不留下僵尸进程。
            // SAFETY: KILL 为合法调用号；child_pid 是本进程 fork 出的子进程，
            // SIGKILL 是合法信号。
            let _ = unsafe { syscall2(constants::KILL, child_pid as usize, SIGKILL) };
            loop {
                let mut status: i32 = 0;
                // SAFETY: status 指向本栈帧上的有效 i32。
                match unsafe { wait4(child_pid, &mut status as *mut i32, 0, core::ptr::null_mut()) }
                {
                    Ok(_) => break,
                    Err(error) if errno(&error) == EINTR => continue,
                    Err(_) => break,
                }
            }
        }
        return None;
    }

    if (status & 0x7f) != 0 {
        // 子进程被信号终止：无法判定。
        return None;
    }

    // 子进程正常退出：0 表示 seize 成功，1 表示 seize 被拒绝，按无法判定处理。
    let exit_code = (status >> 8) & 0xff;
    let outcome: Option<bool> =
        lib_unknown_opaque::cfg_if!(exit_code == 0, { Some(true) }, { None });
    let pass = outcome?;
    crate::merge_token(&mut ret, crate::step_token(pass));
    Some(ret)
}
