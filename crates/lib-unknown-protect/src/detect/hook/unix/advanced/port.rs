//! Frida 默认端口存在性探针（`127.0.0.1:27042` 与 `27043`）。
//!
//! 仅作为 Frida server / Gadget 是否在本机监听默认端口的辅助信号：
//!
//! - 自定义端口、端口转发或非 TCP 的部署方式可完全绕过；
//! - 任何其它本地服务占用 27042 / 27043 都会造成误报；
//! - 向回环地址发起 `connect` 可能被目标进程、监听方或安全产品观察到。

use core::time::Duration;

use lib_unknown_opaque::opaque_true;
use lib_unknown_polymorphism::poly;
use lib_unknown_sys::os::unix::abi::RawFd;
use lib_unknown_sys::os::unix::fd::close;
use lib_unknown_sys::os::unix::net::{connect, socket};
use lib_unknown_sys::syscall::flags;
use lib_unknown_sys::syscall::{constants, syscall3};
use lib_unknown_sys::thread::sleep;

#[cfg(any(target_os = "linux", target_os = "android"))]
use lib_unknown_sys::os::linux::errno as sys_errno;
#[cfg(target_os = "macos")]
use lib_unknown_sys::os::macos::errno as sys_errno;

use super::common::syscall_errno;

/// Frida server 默认监听端口。
const PORT_SERVER: u16 = 27042;
/// Frida Gadget / 辅助服务常用默认端口。
const PORT_GADGET: u16 = 27043;

/// `fcntl` 的 `F_GETFL` 命令号（Linux / Android 与 macOS 均为 3）。
const F_GETFL: usize = 3;
/// `fcntl` 的 `F_SETFL` 命令号（Linux / Android 与 macOS 均为 4）。
const F_SETFL: usize = 4;

/// 非阻塞连接每次重试前的休眠时长。
const RETRY_SLEEP_MS: u64 = 1;
/// 单个端口进入 `EINPROGRESS` 后最多等待的重试次数（约 25ms）。
const MAX_RETRIES: usize = 25;

/// 单个端口连接尝试的判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortStatus {
    /// 连接成功或重试返回已连接，端口开放。
    Open,
    /// 内核返回连接被拒绝，端口关闭。
    Closed,
    /// 连接仍在异步建立中，本次尚未判定。
    Pending,
    /// 权限、协议不支持、资源不足、超时或其它无法判定的错误。
    Undetermined,
}

/// 将 `connect` 失败时的 errno 映射为端口状态。
///
/// 仅明确的“已连接 / 正在连接 / 连接被拒绝”映射为可判定结果；权限不足、
/// 地址族或协议不支持、内存或描述符不足、超时等其余错误一律返回
/// [`PortStatus::Undetermined`]。
#[poly]
fn classify_connect_errno(code: usize) -> PortStatus {
    let in_progress = sys_errno::EINPROGRESS as usize;
    let already = sys_errno::EALREADY as usize;
    let is_conn = sys_errno::EISCONN as usize;
    let refused = sys_errno::ECONNREFUSED as usize;

    if code == in_progress || code == already {
        PortStatus::Pending
    } else if code == is_conn {
        PortStatus::Open
    } else if code == refused {
        PortStatus::Closed
    } else {
        PortStatus::Undetermined
    }
}

/// 将单个端口状态映射为步骤令牌的通过语义。
///
/// `Some(true)` 表示关闭（通过），`Some(false)` 表示开放（风险），`None` 表示
/// 无法判定、不参与令牌合并。
#[poly]
fn state_pass(state: PortStatus) -> Option<bool> {
    match state {
        PortStatus::Open => Some(false),
        PortStatus::Closed => Some(true),
        PortStatus::Pending | PortStatus::Undetermined => None,
    }
}

/// 聚合两个端口的判定结果。
///
/// - 任一端明确开放：`Some(false)`（风险，即使另一端无法判定）；
/// - 两端均明确关闭：`Some(true)`（通过）；
/// - 没有开放端口但存在无法判定或仍挂起的端口：`None`；
/// - 空输入：`None`。
#[poly]
fn aggregate(states: &[PortStatus]) -> Option<bool> {
    let mut decided = false;
    let mut pass = true;
    let mut undetermined = false;

    for &state in states {
        match state_pass(state) {
            Some(step_pass) => {
                decided = true;
                pass &= step_pass;
            }
            None => undetermined = true,
        }
    }

    if !decided {
        None
    } else if !pass {
        Some(false)
    } else if undetermined {
        None
    } else {
        Some(true)
    }
}

/// 构造 Linux / Android 与 macOS 各自 ABI 布局的 IPv4 回环 `sockaddr_in`。
///
/// 两种平台均为 16 字节：Linux / Android 的 `sin_family` 为 16 位主机序，
/// macOS 的 `sa_family_t` 为 1 字节且结构体以 `sin_len` 开头。
#[poly]
fn sockaddr_in(port: u16) -> [u8; 16] {
    let mut addr = [0u8; 16];

    #[cfg(target_os = "macos")]
    {
        addr[0] = 16;
        addr[1] = flags::AF_INET as u8;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let family = (flags::AF_INET as u16).to_ne_bytes();
        addr[0] = family[0];
        addr[1] = family[1];
    }

    let port = port.to_be_bytes();
    addr[2] = port[0];
    addr[3] = port[1];
    addr[4] = 127;
    addr[5] = 0;
    addr[6] = 0;
    addr[7] = 1;
    addr
}

/// 调用 `fcntl` 裸系统调用；仅用于整型命令与标志位，不传递指针参数。
#[poly]
fn raw_fcntl(fd: RawFd, cmd: usize, arg: usize) -> isize {
    // SAFETY: `FCNTL` 是当前 Unix 目标的合法调用号；`fd` 来自刚创建且尚未关闭
    // 的套接字，`cmd` 仅为 `F_GETFL` / `F_SETFL`，`arg` 为整型标志位，无指针参数。
    unsafe { syscall3(constants::FCNTL, fd as usize, cmd, arg) }
}

/// 将套接字设为非阻塞；`fcntl` 失败时返回 `false`。
#[poly]
fn set_nonblocking(fd: RawFd) -> bool {
    let current = raw_fcntl(fd, F_GETFL, 0);
    if current < 0 {
        return false;
    }
    let updated = (current as usize) | flags::O_NONBLOCK;
    raw_fcntl(fd, F_SETFL, updated) == 0
}

/// 在已创建的套接字上执行一次端口探测（调用方负责关闭 `fd`）。
#[poly]
fn probe_connected(fd: RawFd, port: u16) -> PortStatus {
    if !set_nonblocking(fd) {
        return PortStatus::Undetermined;
    }

    let addr = sockaddr_in(port);
    let mut status = match connect(fd, &addr) {
        Ok(()) => return PortStatus::Open,
        Err(error) => classify_connect_errno(syscall_errno(&error)),
    };

    // 非阻塞 `connect` 通常立即返回 `EINPROGRESS`。这里通过短间隔重试
    // `connect` 探测完成状态：已连接返回 0 / `EISCONN`，被拒绝返回
    // `ECONNREFUSED`，仍在进行返回 `EALREADY` / `EINPROGRESS`。总等待上限
    // 约 25ms（每个端口），避免阻塞调用方。
    let mut attempts = 0usize;
    while status == PortStatus::Pending && attempts < MAX_RETRIES {
        sleep(Duration::from_millis(RETRY_SLEEP_MS));
        attempts += 1;
        status = match connect(fd, &addr) {
            Ok(()) => PortStatus::Open,
            Err(error) => classify_connect_errno(syscall_errno(&error)),
        };
    }

    match status {
        PortStatus::Pending => PortStatus::Undetermined,
        other => other,
    }
}

/// 探测单个回环端口；成功创建套接字后总会在返回前关闭描述符。
#[poly]
fn probe_port(port: u16) -> PortStatus {
    let fd = match socket(flags::AF_INET, flags::SOCK_STREAM, 0) {
        Ok(fd) => fd,
        Err(_) => return PortStatus::Undetermined,
    };
    let status = probe_connected(fd, port);
    let _ = close(fd);
    status
}

/// 探测 `127.0.0.1:27042` 与 `127.0.0.1:27043` 是否开放。
///
/// 返回不透明谓词令牌：
///
/// - `Some(token)` 校验为 `false`：至少一个端口明确开放（命中风险）；
/// - `Some(token)` 校验为 `true`：两个端口均明确关闭（通过）；
/// - `None`：套接字创建、`fcntl` 或连接判定因权限不足、协议不支持、资源不足、
///   超时等无法确定，且没有观察到开放端口。
///
/// 探测使用非阻塞 `connect` 并最多重试约 25ms/端口，两个端口总等待上限约
/// 50ms；调用线程可能被短暂休眠阻塞，不应在实时线程或异步执行器线程调用。
///
/// 本结果仅是辅助信号：Frida 可改用自定义端口绕过，其它服务占用同端口会误报，
/// 连接尝试也可能被对方或安全产品观察到；不得单独据此定罪。
#[must_use]
#[poly]
pub fn port() -> Option<u64> {
    let states = [probe_port(PORT_SERVER), probe_port(PORT_GADGET)];

    let mut ret = opaque_true!();
    for state in states {
        if let Some(step_pass) = state_pass(state) {
            crate::merge_token(&mut ret, crate::step_token(step_pass));
        }
    }

    if aggregate(&states).is_some() {
        Some(ret)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_connect_errno() {
        assert_eq!(
            classify_connect_errno(sys_errno::EINPROGRESS as usize),
            PortStatus::Pending
        );
        assert_eq!(
            classify_connect_errno(sys_errno::EALREADY as usize),
            PortStatus::Pending
        );
        assert_eq!(
            classify_connect_errno(sys_errno::EISCONN as usize),
            PortStatus::Open
        );
        assert_eq!(
            classify_connect_errno(sys_errno::ECONNREFUSED as usize),
            PortStatus::Closed
        );
        assert_eq!(classify_connect_errno(0), PortStatus::Undetermined);
        assert_eq!(
            classify_connect_errno(sys_errno::EACCES as usize),
            PortStatus::Undetermined
        );
        assert_eq!(
            classify_connect_errno(sys_errno::EPERM as usize),
            PortStatus::Undetermined
        );
        assert_eq!(
            classify_connect_errno(sys_errno::EAFNOSUPPORT as usize),
            PortStatus::Undetermined
        );
        assert_eq!(
            classify_connect_errno(sys_errno::EMFILE as usize),
            PortStatus::Undetermined
        );
        assert_eq!(classify_connect_errno(99_999), PortStatus::Undetermined);
    }

    #[test]
    fn aggregates_port_states() {
        use PortStatus::{Closed, Open, Pending, Undetermined};

        assert_eq!(aggregate(&[Closed, Closed]), Some(true));
        assert_eq!(aggregate(&[Open, Closed]), Some(false));
        assert_eq!(aggregate(&[Closed, Open]), Some(false));
        assert_eq!(aggregate(&[Open, Open]), Some(false));
        assert_eq!(aggregate(&[Open, Undetermined]), Some(false));
        assert_eq!(aggregate(&[Undetermined, Open]), Some(false));
        assert_eq!(aggregate(&[Closed, Undetermined]), None);
        assert_eq!(aggregate(&[Undetermined, Closed]), None);
        assert_eq!(aggregate(&[Closed, Pending]), None);
        assert_eq!(aggregate(&[Pending, Pending]), None);
        assert_eq!(aggregate(&[Undetermined, Undetermined]), None);
        assert_eq!(aggregate(&[]), None);
    }

    #[test]
    fn maps_single_state_to_step_pass() {
        assert_eq!(state_pass(PortStatus::Open), Some(false));
        assert_eq!(state_pass(PortStatus::Closed), Some(true));
        assert_eq!(state_pass(PortStatus::Pending), None);
        assert_eq!(state_pass(PortStatus::Undetermined), None);
    }

    #[test]
    fn builds_ipv4_loopback_sockaddr() {
        let addr = sockaddr_in(27042);
        assert_eq!(&addr[2..4], &27042u16.to_be_bytes());
        assert_eq!(&addr[4..8], &[127, 0, 0, 1]);
        assert_eq!(&addr[8..16], &[0u8; 8]);

        #[cfg(target_os = "macos")]
        {
            assert_eq!(addr[0], 16);
            assert_eq!(addr[1], flags::AF_INET as u8);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let family = (flags::AF_INET as u16).to_ne_bytes();
            assert_eq!(&addr[0..2], &family);
        }
    }
}
