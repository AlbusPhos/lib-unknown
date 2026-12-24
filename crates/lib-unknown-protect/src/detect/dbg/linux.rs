//! Linux / Android 反调试探针。
//!
//! 通过裸系统调用读取 `/proc/self/*` 并与注入框架痕迹比对；
//! [`ptrace_traceme`] 通过子进程 seize 父进程判断可跟踪性。
//!
//! 每个探针返回 `Option<u64>`：`Some(token)` 为不透明谓词令牌，校验为
//! `true` 表示检查通过、无风险，`false` 表示命中风险；`None` 表示无法判定。
//!
//! [`ptrace_traceme`] 会 fork 子进程并要求单线程启动阶段，因此不参与
//! [`check`](crate::detect::dbg::check) 的默认聚合，只能单独调用。聚合函数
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

/// 有界读取的结果。
struct ReadOutcome {
    /// 实际读取到的字节。
    bytes: Vec<u8>,
    /// 是否观察到 EOF；`false` 表示达到上限或读取中途出错，内容可能不完整。
    complete: bool,
}

/// 从文件路径读取至多 `limit` 字节。
///
/// `open` 使用 `O_CLOEXEC` 避免描述符泄漏到子进程；读取循环处理 `EINTR`。
/// 返回 `Some(ReadOutcome)` 表示遇到 EOF 或取得部分数据：
///
/// - `complete == true`：到达上限前读到 EOF，内容完整（可为空）；
/// - `complete == false`：达到 `limit` 上限或读取中途出错，内容可能不完整。
///
/// 打开失败或尚未读到任何数据即出错时返回 `None`；已有部分数据时即使随后
/// 出错也返回该部分数据并标记 `complete == false`。
#[poly]
fn read_limited(path: &CStr, limit: usize) -> Option<ReadOutcome> {
    let fd = open(path, flags::O_RDONLY | flags::O_CLOEXEC, 0).ok()?;
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];
    let mut complete = false;

    loop {
        if output.len() >= limit {
            break;
        }
        let want = (limit - output.len()).min(chunk.len());
        match read(fd, &mut chunk[..want]) {
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            Err(error) if errno(&error) == EINTR => continue,
            Err(_) => break,
        }
    }

    let _ = close(fd);
    if output.is_empty() && !complete {
        None
    } else {
        Some(ReadOutcome {
            bytes: output,
            complete,
        })
    }
}

/// `/proc/self/status` 单个字段的解析结果。
#[derive(Debug, PartialEq, Eq)]
enum StatusNumber {
    /// 未找到以给定前缀开头的行。
    Missing,
    /// 找到目标行，但数值缺失或格式非法。
    Invalid,
    /// 成功解析出的非负数值。
    Value(u64),
}

/// 解析 `/proc/self/status` 风格文本中首个以 `prefix` 开头的行的数值。
///
/// 使用 `String::from_utf8_lossy` 处理非 UTF-8 字节，避免无关字段的非 UTF-8
/// 内容导致整体失败；调用方可区分行缺失与行存在但数值非法。两者都不静默按
/// 0 处理。
#[poly]
fn status_number(contents: &[u8], prefix: &[u8]) -> StatusNumber {
    let text = String::from_utf8_lossy(contents);
    let Some(line) = text
        .lines()
        .find(|line| line.as_bytes().starts_with(prefix))
    else {
        return StatusNumber::Missing;
    };
    let Some(value) = line.split(':').nth(1) else {
        return StatusNumber::Invalid;
    };
    match value.trim().parse::<u64>() {
        Ok(value) => StatusNumber::Value(value),
        Err(_) => StatusNumber::Invalid,
    }
}

/// 读取 `/proc/self/status` 并解析指定字段。
///
/// 找到目标行并成功解析即可使用（即使整体内容因达到上限未读到 EOF）；
/// 打开/读取失败、目标行缺失或数值非法时返回 `None`（无法判定）。
#[poly]
fn status_field(prefix: &[u8]) -> Option<u64> {
    let path_bytes = hide_bytes!(b"/proc/self/status\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let outcome = read_limited(path, 8192)?;
    match status_number(&outcome.bytes, prefix) {
        StatusNumber::Value(value) => Some(value),
        StatusNumber::Missing | StatusNumber::Invalid => None,
    }
}

/// `TracerPid` 是否表示当前进程未被调试器跟踪。
///
/// 仅 `0` 表示未被跟踪；非零表示已有调试器附着，属于风险。
#[poly]
fn tracer_pid_is_clear(pid: u64) -> bool {
    pid == 0
}

/// 检查 `/proc/self/status` 的 `TracerPid` 是否非零。
///
/// 校验令牌为 `true` 表示 `TracerPid == 0`（未被跟踪），`false` 表示发现调试器。
/// `TracerPid` 行缺失、读取失败或数值格式异常时返回 `None`（无法判定），不会
/// 按未跟踪处理。
#[poly]
pub fn tracer_pid() -> Option<u64> {
    let pid = status_field(&hide_bytes!(b"TracerPid:"))?;
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(tracer_pid_is_clear(pid)));
    Some(ret)
}

/// 读取 `/proc/self/status` 的 `Threads:` 线程计数。
///
/// 行缺失、读取失败或解析失败时返回 `None`（无法确认单线程）。
#[poly]
fn thread_count() -> Option<usize> {
    let threads = status_field(&hide_bytes!(b"Threads:"))?;
    usize::try_from(threads).ok()
}

/// 检查 `/proc/self/wchan` 是否为 `ptrace_stop`。
///
/// 要求完整读取（达到上限或读取失败时返回 `None`，避免截断内容误判）；内容
/// 去除首尾 NUL 与 ASCII 空白后为空时同样返回 `None`。
/// 校验令牌为 `true` 表示通过，`false` 表示进程停留在 `ptrace_stop`。
#[poly]
pub fn wchan() -> Option<u64> {
    let path_bytes = hide_bytes!(b"/proc/self/wchan\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let outcome = read_limited(path, 128)?;
    if !outcome.complete {
        return None;
    }
    let text = String::from_utf8_lossy(&outcome.bytes);
    let wchan = text.trim_matches(|ch: char| ch == '\0' || ch.is_whitespace());
    if wchan.is_empty() {
        return None;
    }
    let target = hide_bytes!(b"ptrace_stop");
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(wchan.as_bytes() != &target[..]));
    Some(ret)
}

/// 忽略 ASCII 大小写判断 `haystack` 是否包含 `needle`。
#[poly]
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// 从单行 `/proc/self/maps` 中提取用于关键字匹配的路径 basename。
///
/// 去除尾部空白与 ` (deleted)` 后缀后：路径含 `/` 时取最后一个 `/` 之后的
/// basename，避免目录名（如 `/home/frida_user/app`）造成误报；不含 `/` 时
/// 取最后一个空白分隔的 token，以覆盖 `memfd:frida`、`[anon:...]` 等映射。
#[poly]
fn map_basename(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let line = &line[..end];
    let line = line.strip_suffix(b" (deleted)").unwrap_or(line);
    match line.iter().rposition(|&byte| byte == b'/') {
        Some(index) => &line[index + 1..],
        None => line
            .rsplit(|&byte| byte.is_ascii_whitespace())
            .find(|token| !token.is_empty())
            .unwrap_or(&[]),
    }
}

/// 判断单行 `/proc/self/maps` 的映射文件 basename 是否命中注入框架关键字。
///
/// 仅匹配 basename 内的 ASCII 大小写不敏感子串，例如 `libfrida-gum.so`、
/// `libfrida-gum.so (deleted)`、`memfd:frida`、`[anon:frida]` 会命中；
/// `/home/frida_user/app`、`/tmp/qemu-tools/app` 等仅目录名含关键字时不命中。
/// 空行、无路径的匿名映射（如 `[heap]`）不命中。
#[poly]
fn map_line_is_suspicious(line: &[u8]) -> bool {
    let candidate = map_basename(line);
    if candidate.is_empty() {
        return false;
    }
    let keywords: [&[u8]; 13] = [
        &hide_bytes!(b"frida")[..],
        &hide_bytes!(b"xposed")[..],
        &hide_bytes!(b"lsposed")[..],
        &hide_bytes!(b"edxposed")[..],
        &hide_bytes!(b"magisk")[..],
        &hide_bytes!(b"riru")[..],
        &hide_bytes!(b"zygisk")[..],
        &hide_bytes!(b"sandhook")[..],
        &hide_bytes!(b"xhook")[..],
        &hide_bytes!(b"substrate")[..],
        &hide_bytes!(b"qemu")[..],
        &hide_bytes!(b"valgrind")[..],
        &hide_bytes!(b"libmemtrack")[..],
    ];
    keywords
        .iter()
        .any(|keyword| contains_ignore_ascii_case(candidate, keyword))
}

/// 扫描 `/proc/self/maps` 是否含注入框架关键字。
///
/// 逐行取映射文件路径的 basename 做关键字匹配，避免整段 maps 子串匹配导致
/// `/home/frida_user/...` 等良性目录误报。`frida` / `xposed` 等命中按调试痕迹
/// 处理；`valgrind` / `qemu` 同样编码为命中事实，由调用方决定后续策略。
/// 校验令牌为 `true` 表示未发现可疑映射库，`false` 表示命中关键字。
///
/// `/proc/self/maps` 未能完整读取（超过 512 KiB 上限或读取错误）时返回
/// `None`（无法判定），不返回通过令牌。
#[poly]
pub fn suspicious_dylibs() -> Option<u64> {
    let path_bytes = hide_bytes!(b"/proc/self/maps\0");
    let path = CStr::from_bytes_with_nul(&path_bytes).ok()?;
    let outcome = read_limited(path, 512 * 1024)?;
    if !outcome.complete {
        return None;
    }
    let suspicious = outcome
        .bytes
        .split(|&byte| byte == b'\n')
        .any(map_line_is_suspicious);
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(!suspicious));
    Some(ret)
}

/// 把 `PTRACE_SEIZE` 失败的 errno 映射为非零子进程退出码。
///
/// 退出码只保留低 7 位并保证非零，避免 0 被误读为 seize 成功。仅由 fork 子
/// 进程在 `exit` 前调用，不分配、不加锁。
#[poly]
fn seize_failure_exit_code(errno_value: isize) -> i32 {
    let code = (errno_value & 0x7f) as i32;
    if code == 0 { 1 } else { code }
}

/// 将子进程退出状态码映射为 seize 探测结论。
///
/// 仅退出码 `0` 表示 seize 成功（`Some(true)`）；非零（Yama / 权限限制等）
/// 无法判定，返回 `None`。
#[poly]
fn seize_exit_outcome(exit_code: i32) -> Option<bool> {
    if exit_code == 0 { Some(true) } else { None }
}

/// 用子进程尝试 seize 父进程，判断当前进程能否被 ptrace 跟踪。
///
/// 只应在进程初始化、尚未启动其它线程时调用：`fork` 在多线程进程中只复制
/// 调用线程，子进程只能执行裸系统调用并立即退出。函数在运行时读取
/// `/proc/self/status` 的 `Threads:` 计数，多线程或无法确认单线程时返回
/// `None`；内部锁已被占用（并发调用或信号处理函数重入）时同样返回 `None`，
/// 不空转等待。
///
/// 判定顺序：
///
/// 1. 读取 `/proc/self/status` 的 `TracerPid`：非零表示已有调试器附着，立即
///    返回风险令牌（校验为 `false`）；读取/解析失败返回 `None`。
/// 2. 以无效 PID `-1` 调用 `PTRACE_PEEKTEXT`：`ESRCH` 为未被跟踪的正常表现，
///    继续后续探测；异常成功返回风险令牌；`EPERM` / `ENOSYS` 等其它错误
///    （Yama、seccomp 或权限限制）返回 `None`，不误报风险。
/// 3. `fork` 子进程执行 `PTRACE_SEIZE` 父进程：子进程成功时退出码为 `0`，
///    失败时退出码为非零 errno 截断值。仅退出码 `0` 判定为通过令牌
///    （校验为 `true`）；非零（例如 Yama `ptrace_scope` 拒绝）返回 `None`。
///
/// 子进程用 `PTRACE_SEIZE` 建立跟踪关系后立即退出：`SEIZE` 不停止 tracee，
/// 内核又会在 tracer 退出时自动解除跟踪，因此父进程从不进入 ptrace-stop，
/// 不存在「子进程在 detach 前崩溃导致父进程永久停住」的窗口，也无需
/// `PTRACE_INTERRUPT` / `PTRACE_DETACH`。
///
/// 父进程以 `WNOHANG` 轮询等待子进程（最多 10,000 次、`EINTR` 重试、停止态
/// 继续等待）；超时后发送 `SIGKILL` 并阻塞回收。等待遇到非 `EINTR` 错误、
/// 子进程已被外部回收（`ESRCH` / `ECHILD`，此时不发送信号）或未能成功回收
/// 时均返回 `None`。本实现尽力避免遗留僵尸进程，但依赖下方前置条件。
///
/// 本探针不在 [`check`](crate::detect::dbg::check) 的默认聚合中，需要单独调用。
///
/// # 前置条件
///
/// - 单线程（函数会自行确认，不满足时返回 `None`）；
/// - 建议在启动阶段调用，避免与其他创建子进程或安装 `SIGCHLD` 处理器的
///   代码并发；若并发代码抢先回收子进程或修改 `SIGCHLD` 处置，可能无法
///   取得退出状态并返回 `None`；
/// - 需要内核允许 `ptrace`（Yama `ptrace_scope`、seccomp 或缺失 ptrace
///   支持时返回 `None`）。
///
/// # Panics
///
/// 本函数不 panic；所有无法判定的情况都返回 `None`。
#[poly]
pub fn ptrace_traceme() -> Option<u64> {
    let _guard = CHECK_LOCK.try_lock()?;

    // 已附着调试器优先按 TracerPid 判为风险；读取或解析失败则无法判定。
    let tracer_pid = status_field(&hide_bytes!(b"TracerPid:"))?;
    if !tracer_pid_is_clear(tracer_pid) {
        return Some(crate::step_token(false));
    }

    // 无效 PID 的 PEEKTEXT 在未被跟踪时应返回 ESRCH；异常成功说明环境异常，
    // 其它错误（EPERM / ENOSYS / seccomp / 权限限制等）不能误报为风险。
    // SAFETY: 仅使用无效 PID 探测 ptrace 状态，不读写目标内存。
    match unsafe { ptrace(ptrace_req::PTRACE_PEEKTEXT, -1, 0, 0) } {
        Err(error) if errno(&error) == ESRCH => {}
        Err(_) => return None,
        Ok(_) => return Some(crate::step_token(false)),
    }

    // 多线程进程中 fork 只复制调用线程；无法确认单线程时不做判定。
    if thread_count()? > 1 {
        return None;
    }

    let parent_pid = getpid();
    // SAFETY: 子进程只执行裸 ptrace 与 exit 系统调用；调用前已确认单线程。
    let child_pid = unsafe { fork() }.ok()?;

    if child_pid == 0 {
        // 子进程：只允许裸系统调用，不分配、不加锁、不执行 Rust 析构。
        // SAFETY: SEIZE 不读写目标内存，仅建立跟踪关系；父进程随即退出前
        // 内核在 tracer 退出时自动解除跟踪，父进程不会进入 ptrace-stop。
        match unsafe { ptrace(PTRACE_SEIZE, parent_pid, 0, 0) } {
            Ok(_) => exit(0),
            Err(error) => exit(seize_failure_exit_code(errno(&error))),
        }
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
            // 超时或等待失败：尽力强制终止并阻塞回收，减少遗留僵尸进程。
            // SAFETY: KILL 为合法调用号；child_pid 是本进程 fork 出的子进程，
            // SIGKILL 是合法信号。
            let _ = unsafe { syscall2(constants::KILL, child_pid as usize, SIGKILL) };
            loop {
                let mut reap_status: i32 = 0;
                // SAFETY: reap_status 指向本栈帧上的有效 i32。
                match unsafe {
                    wait4(
                        child_pid,
                        &mut reap_status as *mut i32,
                        0,
                        core::ptr::null_mut(),
                    )
                } {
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

    // 子进程正常退出：仅退出码 0 表示 seize 成功，其余按无法判定处理。
    let exit_code = (status >> 8) & 0xff;
    let pass = seize_exit_outcome(exit_code)?;
    let mut ret = opaque_true!();
    crate::merge_token(&mut ret, crate::step_token(pass));
    Some(ret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use lib_unknown_opaque::verify;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};

    /// 进程内唯一的临时文件路径，析构时自动删除。
    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(tag: &str, contents: &[u8]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_detect_dbg_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).expect("write temp file");
            Self { path }
        }

        fn c_path(&self) -> CString {
            path_to_cstring(&self.path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// 进程内唯一的临时目录，析构时递归删除。
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(std::format!(
                "lib_unknown_detect_dbg_dir_{}_{}_{}",
                tag,
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn c_path(&self) -> CString {
            path_to_cstring(&self.path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn path_to_cstring(path: &Path) -> CString {
        CString::new(path.to_string_lossy().as_bytes()).expect("temp path contains no NUL")
    }

    fn missing_c_path() -> CString {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(std::format!(
            "lib_unknown_detect_dbg_missing_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        path_to_cstring(&path)
    }

    #[test]
    fn status_number_parses_tracer_pid_and_threads() {
        let contents = b"Name:\tapp\nTracerPid:\t0\nThreads:\t1\n";
        assert_eq!(
            status_number(contents, b"TracerPid:"),
            StatusNumber::Value(0)
        );
        assert_eq!(status_number(contents, b"Threads:"), StatusNumber::Value(1));
        assert_eq!(
            status_number(b"TracerPid: 1234\n", b"TracerPid:"),
            StatusNumber::Value(1234)
        );
    }

    #[test]
    fn status_number_distinguishes_missing_and_invalid() {
        assert_eq!(
            status_number(b"Name:\tapp\nThreads:\t1\n", b"TracerPid:"),
            StatusNumber::Missing
        );
        assert_eq!(status_number(b"", b"Threads:"), StatusNumber::Missing);
        assert_eq!(
            status_number(b"TracerPid:\tabc\n", b"TracerPid:"),
            StatusNumber::Invalid
        );
        assert_eq!(
            status_number(b"TracerPid:\n", b"TracerPid:"),
            StatusNumber::Invalid
        );
        assert_eq!(
            status_number(b"TracerPid:\t-1\n", b"TracerPid:"),
            StatusNumber::Invalid
        );
    }

    #[test]
    fn status_number_tolerates_non_utf8_fields() {
        let contents = b"Name:\xff\xfe\nTracerPid:\t42\n";
        assert_eq!(
            status_number(contents, b"TracerPid:"),
            StatusNumber::Value(42)
        );
        assert_eq!(
            status_number(b"TracerPid:\xff\n", b"TracerPid:"),
            StatusNumber::Invalid
        );
    }

    #[test]
    fn tracer_pid_zero_is_clear() {
        assert!(tracer_pid_is_clear(0));
        assert!(!tracer_pid_is_clear(1));
        assert!(!tracer_pid_is_clear(1234));
    }

    #[test]
    fn map_basename_extracts_path_or_last_token() {
        assert_eq!(
            map_basename(b"/usr/lib/libfrida-gum.so"),
            b"libfrida-gum.so"
        );
        assert_eq!(map_basename(b"/home/frida_user/app"), b"app");
        assert_eq!(map_basename(b"/tmp/qemu-tools/app"), b"app");
        assert_eq!(
            map_basename(b"7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libfoo.so"),
            b"libfoo.so"
        );
        assert_eq!(
            map_basename(b"libfrida-gum.so (deleted)"),
            b"libfrida-gum.so"
        );
        assert_eq!(
            map_basename(b"7f00 rw-p 00000000 00:00 0 memfd:frida"),
            b"memfd:frida"
        );
        assert_eq!(map_basename(b""), b"");
    }

    #[test]
    fn suspicious_lines_match_basename_only() {
        let suspicious = [
            &b"7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libfrida-gum.so"[..],
            b"7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libfrida-gum.so (deleted)",
            b"7f00-7f01 r-xp 00000000 08:01 1 /opt/xposed/libxposed.so",
            b"7f00-7f01 r-xp 00000000 08:01 1 /system/lib64/libmemTrack.so",
            b"7f00-7f01 rw-p 00000000 00:00 0 /memfd:frida-agent (deleted)",
            b"7f00-7f01 rw-p 00000000 00:00 0 memfd:frida",
            b"7f00-7f01 rw-p 00000000 00:00 0 [anon:frida]",
            b"7f00-7f01 rw-p 00000000 00:00 0 [anon:zygisk]",
            b"/opt/valgrind/lib/valgrind.so",
            b"qemu",
        ];
        for line in suspicious {
            assert!(map_line_is_suspicious(line), "expected risky: {line:?}");
        }

        let benign = [
            &b"7f00-7f01 r-xp 00000000 08:01 1 /home/frida_user/app"[..],
            b"7f00-7f01 r-xp 00000000 08:01 1 /tmp/qemu-tools/app",
            b"7f00-7f01 r-xp 00000000 08:01 1 /home/frida/app/libnative.so",
            b"7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libc.so.6",
            b"7f00-7f01 rw-p 00000000 00:00 0 [heap]",
            b"7f00-7f01 rw-p 00000000 00:00 0 [stack]",
            b"7f00-7f01 rw-p 00000000 00:00 0 [anon:benign]",
            b"7f00-7f01 rw-p 00000000 00:00 0 ",
            b"",
            b"\0\0\0",
            b"malformed-line-without-keyword",
        ];
        for line in benign {
            assert!(!map_line_is_suspicious(line), "unexpected risk: {line:?}");
        }
    }

    #[test]
    fn deleted_suffix_matches_without_directory() {
        assert!(map_line_is_suspicious(b"libfrida-gum.so (deleted)"));
        assert!(!map_line_is_suspicious(b"libbenign.so (deleted)"));
    }

    #[test]
    fn read_limited_reports_eof_limit_and_errors() {
        let empty = TempFile::new("empty", b"");
        let outcome = read_limited(&empty.c_path(), 8).expect("empty file reads");
        assert_eq!(outcome.bytes, b"");
        assert!(outcome.complete);

        let small = TempFile::new("small", b"abc");
        let outcome = read_limited(&small.c_path(), 8).expect("small file reads");
        assert_eq!(outcome.bytes, b"abc");
        assert!(outcome.complete);

        let exact = TempFile::new("exact", b"abcd");
        let outcome = read_limited(&exact.c_path(), 4).expect("exact-limit file reads");
        assert_eq!(outcome.bytes, b"abcd");
        assert!(!outcome.complete);

        let long = TempFile::new("long", b"abcdef");
        let outcome = read_limited(&long.c_path(), 4).expect("long file reads prefix");
        assert_eq!(outcome.bytes, b"abcd");
        assert!(!outcome.complete);

        let missing = missing_c_path();
        assert!(read_limited(&missing, 8).is_none());

        let dir = TempDir::new("read_error");
        assert!(read_limited(&dir.c_path(), 8).is_none());
    }

    #[test]
    fn seize_exit_mapping_only_accepts_zero() {
        assert_eq!(seize_exit_outcome(0), Some(true));
        for code in [1, 2, 13, 38, 255] {
            assert_eq!(seize_exit_outcome(code), None);
        }
        assert_eq!(seize_failure_exit_code(0), 1);
        assert_eq!(seize_failure_exit_code(1), 1);
        assert_eq!(seize_failure_exit_code(13), 13);
        assert_eq!(seize_failure_exit_code(38), 38);
        assert_eq!(seize_failure_exit_code(128), 1);
        assert_eq!(seize_failure_exit_code(-1), 127);
    }

    #[test]
    fn suspicious_dylibs_token_verifies_when_decidable() {
        if let Some(token) = suspicious_dylibs() {
            assert!(verify(token).is_ok());
        }
    }

    #[test]
    fn tracer_pid_token_verifies_when_decidable() {
        if let Some(token) = tracer_pid() {
            assert!(verify(token).is_ok());
        }
    }
}
