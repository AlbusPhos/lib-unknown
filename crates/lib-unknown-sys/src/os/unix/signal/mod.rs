// SPDX-License-Identifier: MPL-2.0

//! POSIX 信号低层原语（Linux / Android / macOS）。
//!
//! 本模块只封装操作系统接口与原始 ABI 布局，不提供处理器注册表、跨平台
//! 异常分类或自动分发：
//!
//! - [`sigaction`] / [`sigaltstack`]：安装、查询与恢复信号处理动作与备用栈；
//! - [`sigprocmask`]：查询、阻塞、解除阻塞或替换当前线程的信号掩码；
//! - [`SigAction`] / [`StackT`] / [`SigSet`]：与内核或 libSystem 二进制兼容的
//!   参数结构；
//! - [`SigInfo`] / [`UContext`]：信号处理函数收到的 `siginfo_t` 与
//!   `ucontext_t` 的原始布局前缀，供调用方自行读取/修改寄存器；
//! - [`restorer_addr`]：Linux x86_64 / aarch64 上 `rt_sigreturn` 裸跳板地址；
//! - [`consts`]：各平台信号编号、`SA_*` / `SS_*` 标志位、`si_code` 与寄存器
//!   索引常量。
//!
//! # 平台差异
//!
//! - **Linux / Android**：直接通过裸系统调用 `rt_sigaction` / `sigaltstack` /
//!   `rt_sigprocmask`，结构体使用内核 UAPI 布局（不是 libc 用户态布局）。x86_64 上安装用户处理函数时
//!   必须设置 `SA_RESTORER` 并将 `SigAction::restorer` 填为 [`restorer_addr`]
//!   （返回时执行 `rt_sigreturn`）；aarch64 未设置时内核可回退到 vDSO `sigtramp`，
//!   但仍建议显式设置以不依赖 vDSO 映射。riscv64 / loongarch64 的内核
//!   `struct sigaction` 不含 `restorer` 字段，`restorer_addr` 返回 0。
//! - **macOS**：通过 [`crate::resolve::resolve_now`] 解析 libSystem 的 `sigaction` /
//!   `sigaltstack` / `sigprocmask` 调用（不触发自动加载），结构体使用 Darwin 用户态布局（`sa_mask` 为 `u32`，
//!   无 `sa_restorer` 字段，由 libSystem 处理返回跳板）。
//!
//! # 安全约定
//!
//! 处理函数由内核/系统在信号上下文中调用，调用方必须保证其 ABI 签名正确且
//! 只执行 async-signal-safe 操作（不得分配、加锁、panic 或在处理函数内调用
//! [`crate::resolve`] / [`crate::resolve::resolve_now`] 等可能触发加载器/解析路径的接口）。本模块不会自动保存
//! 旧处理函数、不会自动链式调用，也不会自动跳过故障指令。
//!
//! # Examples
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "sys-unix", target_os = "linux", target_arch = "x86_64"))]
//! # fn main() {
//! use core::ffi::c_int;
//! use lib_unknown_sys::os::unix::signal::{self, SigAction, SigInfo, UContext, consts};
//!
//! unsafe extern "C" fn on_ill(_sig: c_int, _info: *mut SigInfo, ctx: *mut UContext) {
//!     // 低层接口仅提供原始上下文：由调用方确认指令长度并修改 PC。
//!     unsafe {
//!         (*ctx).uc_mcontext.gregs[consts::REG_RIP as usize] += 2;
//!     }
//! }
//!
//! let mut action = SigAction::new(on_ill as *const () as usize, consts::SA_SIGINFO | consts::SA_RESTORER);
//! action.restorer = signal::restorer_addr();
//! // SAFETY: 动作结构由内核按目标 ABI 读取，处理函数签名与契约已满足。
//! unsafe { signal::sigaction(consts::SIGILL as c_int, Some(&action), None).unwrap() };
//! # }
//! # #[cfg(not(all(feature = "sys-unix", target_os = "linux", target_arch = "x86_64")))]
//! # fn main() {}
//! ```

use core::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
))]
mod restorer;

pub use abi::{MContext, SigAction, SigFlags, SigInfo, SigSet, StackT, UContext};

pub use crate::os::unix::SysResult;

/// 信号处理函数地址。
///
/// 对应设置了 `SA_SIGINFO` 时的 `void (*)(int, siginfo_t *, void *)`；第三个参数
/// 在 Linux/macOS 上指向 `ucontext_t`（本模块的 [`UContext`]）。
pub type SignalHandler = unsafe extern "C" fn(c_int, *mut SigInfo, *mut UContext);

/// 默认信号动作地址（`SIG_DFL`）。
pub const SIG_DFL: usize = 0;
/// 忽略信号地址（`SIG_IGN`）。
pub const SIG_IGN: usize = 1;

/// 各平台原始信号常量。
///
/// 该模块只包含纯数值常量，具体语义见各 OS 头文件（Linux `signal.h` /
/// `asm-generic/signal.h`，macOS `sys/signal.h`）。
pub mod consts {
    #![allow(missing_docs)]

    use core::ffi::c_int;

    /// 平台信号处理动作 flags 的类型。
    pub type SigFlags = super::SigFlags;

    // ---- 信号编号 ----
    pub const SIGILL: c_int = 4;
    pub const SIGTRAP: c_int = 5;
    pub const SIGABRT: c_int = 6;
    pub const SIGFPE: c_int = 8;
    pub const SIGSEGV: c_int = 11;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIGBUS: c_int = 7;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIGSYS: c_int = 31;

    #[cfg(target_os = "macos")]
    pub const SIGBUS: c_int = 10;
    #[cfg(target_os = "macos")]
    pub const SIGSYS: c_int = 12;
    #[cfg(target_os = "macos")]
    pub const SIGEMT: c_int = 7;

    // ---- sigprocmask how ----
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIG_BLOCK: c_int = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIG_UNBLOCK: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIG_SETMASK: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const SIG_BLOCK: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const SIG_UNBLOCK: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const SIG_SETMASK: c_int = 3;

    // ---- SA_* ----
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SA_SIGINFO: SigFlags = 0x0000_0004;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SA_ONSTACK: SigFlags = 0x0800_0000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SA_RESTART: SigFlags = 0x1000_0000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SA_NODEFER: SigFlags = 0x4000_0000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SA_RESETHAND: SigFlags = 0x8000_0000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub const SA_RESTORER: SigFlags = 0x0400_0000;

    #[cfg(target_os = "macos")]
    pub const SA_ONSTACK: SigFlags = 0x0001;
    #[cfg(target_os = "macos")]
    pub const SA_RESTART: SigFlags = 0x0002;
    #[cfg(target_os = "macos")]
    pub const SA_RESETHAND: SigFlags = 0x0004;
    #[cfg(target_os = "macos")]
    pub const SA_NODEFER: SigFlags = 0x0010;
    #[cfg(target_os = "macos")]
    pub const SA_SIGINFO: SigFlags = 0x0040;

    // ---- 备用栈状态 ----
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SS_ONSTACK: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SS_DISABLE: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const SS_ONSTACK: c_int = 0x0001;
    #[cfg(target_os = "macos")]
    pub const SS_DISABLE: c_int = 0x0004;

    // ---- si_code ----
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SEGV_MAPERR: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SEGV_ACCERR: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const BUS_ADRALN: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const BUS_ADRERR: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const BUS_OBJERR: c_int = 3;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_ILLOPC: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_ILLOPN: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_ILLADR: c_int = 3;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_ILLTRP: c_int = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_PRVOPC: c_int = 5;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_PRVREG: c_int = 6;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_COPROC: c_int = 7;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const ILL_BADSTK: c_int = 8;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_INTDIV: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_INTOVF: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTDIV: c_int = 3;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTOVF: c_int = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTUND: c_int = 5;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTRES: c_int = 6;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTINV: c_int = 7;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const FPE_FLTSUB: c_int = 8;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const TRAP_BRKPT: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const TRAP_TRACE: c_int = 2;

    #[cfg(target_os = "macos")]
    pub const SEGV_MAPERR: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const SEGV_ACCERR: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const BUS_ADRALN: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const BUS_ADRERR: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const BUS_OBJERR: c_int = 3;
    #[cfg(target_os = "macos")]
    pub const ILL_ILLOPC: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const ILL_ILLTRP: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const ILL_PRVOPC: c_int = 3;
    #[cfg(target_os = "macos")]
    pub const ILL_ILLOPN: c_int = 4;
    #[cfg(target_os = "macos")]
    pub const ILL_ILLADR: c_int = 5;
    #[cfg(target_os = "macos")]
    pub const ILL_PRVREG: c_int = 6;
    #[cfg(target_os = "macos")]
    pub const ILL_COPROC: c_int = 7;
    #[cfg(target_os = "macos")]
    pub const ILL_BADSTK: c_int = 8;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTDIV: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTOVF: c_int = 2;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTUND: c_int = 3;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTRES: c_int = 4;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTINV: c_int = 5;
    #[cfg(target_os = "macos")]
    pub const FPE_FLTSUB: c_int = 6;
    #[cfg(target_os = "macos")]
    pub const FPE_INTDIV: c_int = 7;
    #[cfg(target_os = "macos")]
    pub const FPE_INTOVF: c_int = 8;
    #[cfg(target_os = "macos")]
    pub const TRAP_BRKPT: c_int = 1;
    #[cfg(target_os = "macos")]
    pub const TRAP_TRACE: c_int = 2;

    // ---- Linux x86_64 ucontext gregs 索引 ----
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R8: usize = 0;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R9: usize = 1;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R10: usize = 2;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R11: usize = 3;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R12: usize = 4;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R13: usize = 5;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R14: usize = 6;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_R15: usize = 7;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RDI: usize = 8;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RSI: usize = 9;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RBP: usize = 10;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RBX: usize = 11;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RDX: usize = 12;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RAX: usize = 13;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RCX: usize = 14;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RSP: usize = 15;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_RIP: usize = 16;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_EFL: usize = 17;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_CSGSFS: usize = 18;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_ERR: usize = 19;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_TRAPNO: usize = 20;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_OLDMASK: usize = 21;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    pub const REG_CR2: usize = 22;

    // ---- Linux riscv64 / loongarch64 gregs 索引 ----
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "riscv64", target_arch = "loongarch64")
    ))]
    pub const REG_PC: usize = 0;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "riscv64"
    ))]
    pub const REG_SP: usize = 2;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "loongarch64"
    ))]
    pub const REG_SP: usize = 3;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{restorer_addr, sigaction, sigaltstack, sigprocmask};
#[cfg(target_os = "macos")]
pub use macos::{restorer_addr, sigaction, sigaltstack, sigprocmask};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod abi {
    use super::*;
    use core::ffi::c_void;
    #[allow(unused_imports)]
    use lib_unknown_polymorphism::poly;

    /// 信号动作标志位类型（Linux 内核使用 `unsigned long`）。
    pub type SigFlags = usize;

    /// 内核 `sigset_t`（64 位，1 个字）；对应 `rt_sigaction` 的 8 字节掩码。
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SigSet {
        /// 原始位掩码集合（Linux 内核 `sigset_t` 为单个 64 位字）。
        pub bits: u64,
    }

    impl SigSet {
        /// 以原始位掩码构造信号集合。
        #[must_use]
        pub const fn new(bits: u64) -> Self {
            Self { bits }
        }

        /// 创建不包含任何信号的集合。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let set = SigSet::empty();
        /// assert_eq!(set.bits, 0);
        /// assert!(!set.contains(1));
        /// ```
        #[must_use]
        #[poly]
        pub const fn empty() -> Self {
            Self { bits: 0 }
        }

        /// 创建包含全部掩码位的集合。
        ///
        /// Linux / Android 的 64 位内核掩码对应信号 `1..=64`。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let set = SigSet::full();
        /// assert!(set.contains(1));
        /// assert!(set.contains(64));
        /// ```
        #[must_use]
        #[poly]
        pub const fn full() -> Self {
            Self { bits: u64::MAX }
        }

        /// 将信号 `sig` 加入集合（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Linux / Android 掩码宽度（`1..=64`）时忽略本次操作。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::empty();
        /// set.add(10);
        /// assert!(set.contains(10));
        /// ```
        #[poly]
        pub fn add(&mut self, sig: c_int) {
            if let Some(bit) = signal_bit(sig) {
                self.bits |= bit;
            }
        }

        /// 从集合移除信号 `sig`（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Linux / Android 掩码宽度（`1..=64`）时忽略本次操作。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::full();
        /// set.remove(10);
        /// assert!(!set.contains(10));
        /// ```
        #[poly]
        pub fn remove(&mut self, sig: c_int) {
            if let Some(bit) = signal_bit(sig) {
                self.bits &= !bit;
            }
        }

        /// 判断集合是否包含信号 `sig`（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Linux / Android 掩码宽度（`1..=64`）时返回 `false`。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::empty();
        /// assert!(!set.contains(10));
        /// set.add(10);
        /// assert!(set.contains(10));
        /// ```
        #[must_use]
        #[poly]
        pub fn contains(&self, sig: c_int) -> bool {
            signal_bit(sig).is_some_and(|bit| self.bits & bit != 0)
        }
    }

    #[poly]
    fn signal_bit(sig: c_int) -> Option<u64> {
        if matches!(sig, 1..=64) {
            Some(1u64 << (sig - 1))
        } else {
            None
        }
    }

    /// `stack_t`：备用信号栈描述（Linux 64 位布局）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct StackT {
        /// 备用栈起始指针（低地址端）。
        pub ss_sp: *mut c_void,
        /// 状态标志（[`consts::SS_ONSTACK`] / [`consts::SS_DISABLE`]）。
        pub ss_flags: c_int,
        /// 备用栈字节长度。
        pub ss_size: usize,
    }

    impl StackT {
        /// 按统一参数顺序构造备用栈描述（字段在结构体中的顺序随平台 ABI 排列）。
        #[must_use]
        pub const fn new(ss_sp: *mut c_void, ss_size: usize, ss_flags: c_int) -> Self {
            Self {
                ss_sp,
                ss_flags,
                ss_size,
            }
        }
    }

    /// 内核 `struct sigaction`（`rt_sigaction` 直接读取的布局）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SigAction {
        /// 处理函数地址（[`SIG_DFL`] / [`SIG_IGN`] 或 [`SignalHandler`] 地址）。
        pub handler: usize,
        /// 信号动作标志位。
        pub flags: SigFlags,
        /// `rt_sigreturn` 跳板地址（仅 x86_64 / aarch64 内核布局存在）。
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        pub restorer: usize,
        /// 处理函数执行期间额外阻塞的信号集合。
        pub mask: SigSet,
    }

    impl SigAction {
        /// 构造仅含处理函数地址与 flags、掩码为空的动作。
        #[must_use]
        pub const fn new(handler: usize, flags: SigFlags) -> Self {
            Self {
                handler,
                flags,
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                restorer: 0,
                mask: SigSet::new(0),
            }
        }
    }

    /// `siginfo_t` 的原始布局前缀（Linux 64 位，总计 128 字节）。
    ///
    /// `si_addr` 仅在 `SIGILL` / `SIGFPE` / `SIGSEGV` / `SIGBUS` 等故障信号的
    /// `_sifields` 联合体起始处有效；其他信号可经 `_rest`/原始指针按需解析。
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct SigInfo {
        /// 信号编号。
        pub si_signo: c_int,
        /// 与信号关联的 errno（通常为 0）。
        pub si_errno: c_int,
        /// 信号来源/原因码（`*_MAPERR`、`ILL_*` 等）。
        pub si_code: c_int,
        /// 对齐填充。
        pub _pad: c_int,
        /// 故障地址（`_sifields._sigfault.si_addr`）。
        pub si_addr: *mut c_void,
        /// `siginfo_t` 其余字节（至总计 128 字节）。
        pub _rest: [u8; 104],
    }

    /// 各架构 `mcontext_t` 的寄存器视图前缀。
    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 通用寄存器数组（索引见 `consts::REG_*` 常量）。
        pub gregs: [i64; 23],
        /// 浮点状态指针。
        pub fpregs: *mut c_void,
        /// 保留字段。
        pub _reserved1: [u64; 8],
    }

    /// 各架构 `mcontext_t` 的寄存器视图前缀。
    #[cfg(target_arch = "aarch64")]
    #[repr(C, align(16))]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 触发异常的故障地址。
        pub fault_address: u64,
        /// 通用寄存器 x0–x30。
        pub regs: [u64; 31],
        /// 栈指针。
        pub sp: u64,
        /// 程序计数器。
        pub pc: u64,
        /// 处理器状态寄存器。
        pub pstate: u64,
    }

    /// 各架构 `mcontext_t` 的寄存器视图前缀。
    #[cfg(target_arch = "riscv64")]
    #[repr(C, align(16))]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 通用寄存器数组：索引 0 为 PC，1 为 RA，2 为 SP（见 [`consts::REG_PC`] 等）。
        pub gregs: [u64; 32],
    }

    /// 各架构 `mcontext_t` 的寄存器视图前缀。
    #[cfg(target_arch = "loongarch64")]
    #[repr(C, align(16))]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 程序计数器。
        pub pc: u64,
        /// 通用寄存器数组（r0–r31）。
        pub regs: [u64; 32],
        /// 标志位。
        pub flags: u32,
    }

    /// `ucontext_t` 的原始布局前缀（Linux 内核信号帧）。
    ///
    /// 对 aarch64 / riscv64 / loongarch64，`uc_sigmask` 之后 120 字节为内核
    /// 预留给 1024 位信号集合的扩展区，`uc_mcontext` 位于偏移 176。
    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct UContext {
        /// 上下文标志。
        pub uc_flags: u64,
        /// 恢复后继续执行的上下文。
        pub uc_link: *mut UContext,
        /// 备用栈描述。
        pub uc_stack: StackT,
        /// 机器上下文。
        pub uc_mcontext: MContext,
        /// 信号掩码（内核 8 字节前缀）。
        pub uc_sigmask: SigSet,
    }

    /// `ucontext_t` 的原始布局前缀（Linux 内核信号帧）。
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct UContext {
        /// 上下文标志。
        pub uc_flags: usize,
        /// 恢复后继续执行的上下文。
        pub uc_link: *mut UContext,
        /// 备用栈描述。
        pub uc_stack: StackT,
        /// 信号掩码（内核 8 字节前缀）。
        pub uc_sigmask: SigSet,
        /// 内核为 1024 位信号集合预留的扩展区。
        pub _unused: [u8; 120],
        /// 机器上下文。
        pub uc_mcontext: MContext,
    }
}

#[cfg(target_os = "macos")]
mod abi {
    use super::*;
    use core::ffi::c_void;
    #[allow(unused_imports)]
    use lib_unknown_polymorphism::poly;

    /// 信号动作标志位类型（Darwin `sa_flags` 为 `int`）。
    pub type SigFlags = c_int;

    /// Darwin `sigset_t`（`__darwin_sigset_t`，32 位掩码）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SigSet {
        /// 原始位掩码集合。
        pub bits: u32,
    }

    impl SigSet {
        /// 以原始位掩码构造信号集合。
        #[must_use]
        pub const fn new(bits: u32) -> Self {
            Self { bits }
        }

        /// 创建不包含任何信号的集合。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let set = SigSet::empty();
        /// assert_eq!(set.bits, 0);
        /// assert!(!set.contains(1));
        /// ```
        #[must_use]
        #[poly]
        pub const fn empty() -> Self {
            Self { bits: 0 }
        }

        /// 创建包含全部掩码位的集合。
        ///
        /// Darwin 的 32 位掩码覆盖信号 `1..=32`；系统已定义信号编号为 `1..=31`，
        /// 第 32 位不对应已定义信号。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let set = SigSet::full();
        /// assert!(set.contains(1));
        /// assert!(set.contains(32));
        /// ```
        #[must_use]
        #[poly]
        pub const fn full() -> Self {
            Self { bits: u32::MAX }
        }

        /// 将信号 `sig` 加入集合（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Darwin 掩码宽度（`1..=32`）时忽略本次操作。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::empty();
        /// set.add(10);
        /// assert!(set.contains(10));
        /// ```
        #[poly]
        pub fn add(&mut self, sig: c_int) {
            if let Some(bit) = signal_bit(sig) {
                self.bits |= bit;
            }
        }

        /// 从集合移除信号 `sig`（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Darwin 掩码宽度（`1..=32`）时忽略本次操作。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::full();
        /// set.remove(10);
        /// assert!(!set.contains(10));
        /// ```
        #[poly]
        pub fn remove(&mut self, sig: c_int) {
            if let Some(bit) = signal_bit(sig) {
                self.bits &= !bit;
            }
        }

        /// 判断集合是否包含信号 `sig`（位索引为 `sig - 1`）。
        ///
        /// `sig <= 0` 或超出 Darwin 掩码宽度（`1..=32`）时返回 `false`。
        ///
        /// # Feature Requirement
        ///
        /// 需要启用 `"sys-unix"` 特性。
        ///
        /// # Examples
        ///
        /// ```rust
        /// use lib_unknown_sys::os::unix::signal::SigSet;
        ///
        /// let mut set = SigSet::empty();
        /// assert!(!set.contains(10));
        /// set.add(10);
        /// assert!(set.contains(10));
        /// ```
        #[must_use]
        #[poly]
        pub fn contains(&self, sig: c_int) -> bool {
            signal_bit(sig).is_some_and(|bit| self.bits & bit != 0)
        }
    }

    #[poly]
    fn signal_bit(sig: c_int) -> Option<u32> {
        if matches!(sig, 1..=32) {
            Some(1u32 << (sig - 1))
        } else {
            None
        }
    }

    /// Darwin `stack_t`（注意字段顺序为 `ss_sp` / `ss_size` / `ss_flags`）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct StackT {
        /// 备用栈起始指针。
        pub ss_sp: *mut c_void,
        /// 备用栈字节长度。
        pub ss_size: usize,
        /// 状态标志（[`consts::SS_ONSTACK`] / [`consts::SS_DISABLE`]）。
        pub ss_flags: c_int,
    }

    impl StackT {
        /// 按统一参数顺序构造备用栈描述（字段在结构体中的顺序随平台 ABI 排列）。
        #[must_use]
        pub const fn new(ss_sp: *mut c_void, ss_size: usize, ss_flags: c_int) -> Self {
            Self {
                ss_sp,
                ss_size,
                ss_flags,
            }
        }
    }

    /// Darwin `struct sigaction`（libSystem 用户态布局）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SigAction {
        /// 处理函数地址（`SIG_DFL` / `SIG_IGN` 或 [`SignalHandler`] 地址）。
        pub handler: usize,
        /// 处理函数执行期间额外阻塞的信号集合。
        pub mask: SigSet,
        /// 信号动作标志位。
        pub flags: SigFlags,
    }

    impl SigAction {
        /// 构造仅含处理函数地址与 flags、掩码为空的动作。
        #[must_use]
        pub const fn new(handler: usize, flags: SigFlags) -> Self {
            Self {
                handler,
                mask: SigSet::new(0),
                flags,
            }
        }
    }

    /// Darwin `siginfo_t`（64 位用户态布局，总计 104 字节）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct SigInfo {
        /// 信号编号。
        pub si_signo: c_int,
        /// 与信号关联的 errno。
        pub si_errno: c_int,
        /// 信号来源/原因码（`ILL_*` / `SEGV_*` 等）。
        pub si_code: c_int,
        /// 发送进程 PID（适用于 kill/子进程等场景）。
        pub si_pid: c_int,
        /// 发送进程 UID。
        pub si_uid: u32,
        /// 退出状态/附加状态。
        pub si_status: c_int,
        /// 故障地址（适用于 SIGILL/SIGSEGV/SIGBUS/SIGFPE 等）。
        pub si_addr: *mut c_void,
        /// 信号值（`union sigval`）。
        pub si_value: usize,
        /// band event。
        pub si_band: isize,
        /// 保留区（`unsigned long __pad[7]`）。
        pub _pad: [u64; 7],
    }

    /// Darwin `mcontext_t` 前缀（x86_64：异常状态 + 64 位线程状态）。
    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 异常状态：trapno/cpu/err/faultvaddr。
        pub _es: [u8; 16],
        /// 64 位线程状态前缀（rax…gs）。
        pub rax: u64,
        /// rbx 寄存器。
        pub rbx: u64,
        /// rcx 寄存器。
        pub rcx: u64,
        /// rdx 寄存器。
        pub rdx: u64,
        /// rdi 寄存器。
        pub rdi: u64,
        /// rsi 寄存器。
        pub rsi: u64,
        /// rbp 寄存器。
        pub rbp: u64,
        /// rsp 寄存器。
        pub rsp: u64,
        /// r8 寄存器。
        pub r8: u64,
        /// r9 寄存器。
        pub r9: u64,
        /// r10 寄存器。
        pub r10: u64,
        /// r11 寄存器。
        pub r11: u64,
        /// r12 寄存器。
        pub r12: u64,
        /// r13 寄存器。
        pub r13: u64,
        /// r14 寄存器。
        pub r14: u64,
        /// r15 寄存器。
        pub r15: u64,
        /// 指令指针。
        pub rip: u64,
        /// 标志寄存器。
        pub rflags: u64,
        /// 代码段。
        pub cs: u64,
        /// FS 段。
        pub fs: u64,
        /// GS 段。
        pub gs: u64,
    }

    /// Darwin `mcontext_t` 前缀（aarch64：异常状态 + 64 位线程状态）。
    #[cfg(target_arch = "aarch64")]
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct MContext {
        /// 异常状态：虚拟故障地址。
        pub far: u64,
        /// 异常状态：ESR。
        pub esr: u32,
        /// 异常状态：异常编号。
        pub exception: u32,
        /// 通用寄存器 x0–x28。
        pub x: [u64; 29],
        /// 帧指针 x29。
        pub fp: u64,
        /// 链接寄存器 x30。
        pub lr: u64,
        /// 栈指针。
        pub sp: u64,
        /// 程序计数器。
        pub pc: u64,
        /// 处理器状态寄存器。
        pub cpsr: u32,
        /// 对齐填充。
        pub _pad: u32,
    }

    /// Darwin `ucontext_t`（`_STRUCT_UCONTEXT`，64 位布局）。
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct UContext {
        /// 是否在备用栈上。
        pub uc_onstack: c_int,
        /// 当前信号掩码。
        pub uc_sigmask: SigSet,
        /// 备用栈描述。
        pub uc_stack: StackT,
        /// 链接的上下文。
        pub uc_link: *mut UContext,
        /// 机器上下文大小。
        pub uc_mcsize: usize,
        /// 指向机器上下文（[`MContext`]）的指针。
        pub uc_mcontext: *mut MContext,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    #[test]
    fn linux_x86_64_abi_layout() {
        assert_eq!(size_of::<SigSet>(), 8);
        assert_eq!(size_of::<StackT>(), 24);
        assert_eq!(offset_of!(StackT, ss_sp), 0);
        assert_eq!(offset_of!(StackT, ss_flags), 8);
        assert_eq!(offset_of!(StackT, ss_size), 16);

        assert_eq!(size_of::<SigAction>(), 32);
        assert_eq!(offset_of!(SigAction, handler), 0);
        assert_eq!(offset_of!(SigAction, flags), 8);
        assert_eq!(offset_of!(SigAction, restorer), 16);
        assert_eq!(offset_of!(SigAction, mask), 24);

        assert_eq!(size_of::<SigInfo>(), 128);
        assert_eq!(offset_of!(SigInfo, si_signo), 0);
        assert_eq!(offset_of!(SigInfo, si_errno), 4);
        assert_eq!(offset_of!(SigInfo, si_code), 8);
        assert_eq!(offset_of!(SigInfo, si_addr), 16);

        assert_eq!(size_of::<MContext>(), 256);
        assert_eq!(offset_of!(MContext, gregs), 0);
        assert_eq!(offset_of!(MContext, fpregs), 184);

        assert_eq!(offset_of!(UContext, uc_flags), 0);
        assert_eq!(offset_of!(UContext, uc_link), 8);
        assert_eq!(offset_of!(UContext, uc_stack), 16);
        assert_eq!(offset_of!(UContext, uc_mcontext), 40);
        assert_eq!(offset_of!(UContext, uc_sigmask), 296);
        assert_eq!(size_of::<UContext>(), 304);
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "aarch64"
    ))]
    #[test]
    fn linux_aarch64_abi_layout() {
        assert_eq!(size_of::<SigSet>(), 8);
        assert_eq!(size_of::<StackT>(), 24);
        assert_eq!(offset_of!(StackT, ss_sp), 0);
        assert_eq!(offset_of!(StackT, ss_flags), 8);
        assert_eq!(offset_of!(StackT, ss_size), 16);

        assert_eq!(size_of::<SigAction>(), 32);
        assert_eq!(offset_of!(SigAction, handler), 0);
        assert_eq!(offset_of!(SigAction, flags), 8);
        assert_eq!(offset_of!(SigAction, restorer), 16);
        assert_eq!(offset_of!(SigAction, mask), 24);

        assert_eq!(size_of::<SigInfo>(), 128);
        assert_eq!(offset_of!(SigInfo, si_addr), 16);

        assert_eq!(offset_of!(UContext, uc_stack), 16);
        assert_eq!(offset_of!(UContext, uc_sigmask), 40);
        assert_eq!(offset_of!(UContext, uc_mcontext), 176);
        assert_eq!(offset_of!(MContext, fault_address), 0);
        assert_eq!(offset_of!(MContext, regs), 8);
        assert_eq!(offset_of!(MContext, sp), 256);
        assert_eq!(offset_of!(MContext, pc), 264);
        assert_eq!(offset_of!(MContext, pstate), 272);
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "riscv64"
    ))]
    #[test]
    fn linux_riscv64_abi_layout() {
        assert_eq!(size_of::<SigAction>(), 24);
        assert_eq!(offset_of!(SigAction, handler), 0);
        assert_eq!(offset_of!(SigAction, flags), 8);
        assert_eq!(offset_of!(SigAction, mask), 16);

        assert_eq!(offset_of!(UContext, uc_stack), 16);
        assert_eq!(offset_of!(UContext, uc_sigmask), 40);
        assert_eq!(offset_of!(UContext, uc_mcontext), 176);
        assert_eq!(offset_of!(MContext, gregs), 0);
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "loongarch64"
    ))]
    #[test]
    fn linux_loongarch64_abi_layout() {
        assert_eq!(size_of::<SigAction>(), 24);
        assert_eq!(offset_of!(SigAction, handler), 0);
        assert_eq!(offset_of!(SigAction, flags), 8);
        assert_eq!(offset_of!(SigAction, mask), 16);

        assert_eq!(offset_of!(UContext, uc_stack), 16);
        assert_eq!(offset_of!(UContext, uc_sigmask), 40);
        assert_eq!(offset_of!(UContext, uc_mcontext), 176);
        assert_eq!(offset_of!(MContext, pc), 0);
        assert_eq!(offset_of!(MContext, regs), 8);
        assert_eq!(offset_of!(MContext, flags), 264);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_abi_layout() {
        assert_eq!(size_of::<SigSet>(), 4);
        assert_eq!(size_of::<StackT>(), 24);
        assert_eq!(offset_of!(StackT, ss_sp), 0);
        assert_eq!(offset_of!(StackT, ss_size), 8);
        assert_eq!(offset_of!(StackT, ss_flags), 16);

        assert_eq!(size_of::<SigAction>(), 16);
        assert_eq!(offset_of!(SigAction, handler), 0);
        assert_eq!(offset_of!(SigAction, mask), 8);
        assert_eq!(offset_of!(SigAction, flags), 12);

        assert_eq!(size_of::<SigInfo>(), 104);
        assert_eq!(offset_of!(SigInfo, si_signo), 0);
        assert_eq!(offset_of!(SigInfo, si_errno), 4);
        assert_eq!(offset_of!(SigInfo, si_code), 8);
        assert_eq!(offset_of!(SigInfo, si_pid), 12);
        assert_eq!(offset_of!(SigInfo, si_uid), 16);
        assert_eq!(offset_of!(SigInfo, si_status), 20);
        assert_eq!(offset_of!(SigInfo, si_addr), 24);
        assert_eq!(offset_of!(SigInfo, si_value), 32);
        assert_eq!(offset_of!(SigInfo, si_band), 40);
        assert_eq!(offset_of!(SigInfo, _pad), 48);

        assert_eq!(offset_of!(UContext, uc_onstack), 0);
        assert_eq!(offset_of!(UContext, uc_sigmask), 4);
        assert_eq!(offset_of!(UContext, uc_stack), 8);
        assert_eq!(offset_of!(UContext, uc_link), 32);
        assert_eq!(offset_of!(UContext, uc_mcsize), 40);
        assert_eq!(offset_of!(UContext, uc_mcontext), 48);
    }
}
