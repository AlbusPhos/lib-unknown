// SPDX-License-Identifier: MPL-2.0

//! `os::unix` 进程与信号掩码封装测试。
//!
//! 覆盖 `process::{kill, getppid, getuid, geteuid, getgid, getegid, sched_yield}`、
//! `signal::sigprocmask` 与 [`SigSet`] 位操作。信号掩码为 per-thread 状态，测试
//! 显式保存并在结束时恢复原掩码。

#![cfg(all(
    feature = "sys-unix",
    any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]

use core::ffi::c_int;

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::unix::process::{
    getegid, geteuid, getgid, getpid, getppid, getuid, kill, sched_yield,
};
use lib_unknown_sys::os::unix::signal::{SigSet, consts, sigprocmask};

#[cfg(any(target_os = "linux", target_os = "android"))]
const SIGUSR1: c_int = 10;
#[cfg(target_os = "macos")]
const SIGUSR1: c_int = 30;

const EINVAL: isize = 22;

#[test]
fn sigset_bit_operations() {
    let empty = SigSet::empty();
    assert_eq!(empty.bits, 0);
    assert!(!empty.contains(SIGUSR1));
    assert!(!empty.contains(0));
    assert!(!empty.contains(-1));

    let full = SigSet::full();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        assert_eq!(full.bits, u64::MAX);
        assert!(full.contains(1));
        assert!(full.contains(64));
        assert!(!full.contains(65));
    }
    #[cfg(target_os = "macos")]
    {
        assert_eq!(full.bits, u32::MAX);
        assert!(full.contains(1));
        assert!(full.contains(32));
        assert!(!full.contains(33));
    }

    let mut set = SigSet::empty();
    set.add(SIGUSR1);
    assert!(set.contains(SIGUSR1));
    let bits = set.bits;

    // 非正或超出掩码宽度的信号被忽略。
    set.add(0);
    set.add(-1);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    set.add(65);
    #[cfg(target_os = "macos")]
    set.add(33);
    assert_eq!(set.bits, bits);

    set.remove(SIGUSR1);
    assert!(!set.contains(SIGUSR1));
    assert_eq!(set.bits, 0);
    // 移除不存在的信号是幂等的。
    set.remove(SIGUSR1);
    assert_eq!(set.bits, 0);
}

#[test]
fn sigprocmask_block_query_unblock_roundtrip() {
    let mut original = SigSet::empty();
    sigprocmask(consts::SIG_BLOCK, None, Some(&mut original)).expect("query original mask");

    let mut target = SigSet::empty();
    target.add(SIGUSR1);

    // 阻塞 SIGUSR1 并查询确认。
    sigprocmask(consts::SIG_BLOCK, Some(&target), None).expect("block SIGUSR1");
    let mut current = SigSet::empty();
    sigprocmask(consts::SIG_BLOCK, None, Some(&mut current)).expect("query blocked mask");
    let blocked = current.contains(SIGUSR1);

    // 解除阻塞并确认 old 掩码回写。
    let mut unblocked_old = SigSet::empty();
    sigprocmask(consts::SIG_UNBLOCK, Some(&target), Some(&mut unblocked_old))
        .expect("unblock SIGUSR1");
    let mut after_unblock = SigSet::empty();
    sigprocmask(consts::SIG_BLOCK, None, Some(&mut after_unblock)).expect("query unblocked mask");
    let unblocked = !after_unblock.contains(SIGUSR1);
    let old_had_signal = unblocked_old.contains(SIGUSR1);

    // 用 SIG_SETMASK 重新阻塞，再显式恢复原掩码。
    sigprocmask(consts::SIG_SETMASK, Some(&target), None).expect("set mask with SIGUSR1");
    let mut setmask_current = SigSet::empty();
    sigprocmask(consts::SIG_BLOCK, None, Some(&mut setmask_current)).expect("query setmask");
    let setmask_blocked = setmask_current.contains(SIGUSR1);

    sigprocmask(consts::SIG_SETMASK, Some(&original), None).expect("restore original mask");
    let mut restored = SigSet::empty();
    sigprocmask(consts::SIG_BLOCK, None, Some(&mut restored)).expect("query restored mask");
    let restored_equal = restored.bits == original.bits;

    assert!(blocked);
    assert!(old_had_signal);
    assert!(unblocked);
    assert!(setmask_blocked);
    assert!(restored_equal);
}

#[test]
fn process_identity_and_kill_probe() {
    let pid = getpid();
    assert!(pid > 0);
    assert_eq!(pid as u32, std::process::id());
    assert!(getppid() > 0);

    assert_eq!(getuid(), getuid());
    assert_eq!(geteuid(), geteuid());
    assert_eq!(getgid(), getgid());
    assert_eq!(getegid(), getegid());

    // signal 0 仅做存在性与权限检查，不发送信号。
    kill(pid, 0).expect("kill(pid, 0)");
    kill(pid, 0).expect("kill(pid, 0) repeated");

    // 非法信号返回 EINVAL。
    let err = kill(pid, 999).expect_err("invalid signal should fail");
    assert!(
        matches!(err.err_type(), ErrType::SysCallRet(code) if code == EINVAL),
        "unexpected error: {err}"
    );
}

#[test]
fn sched_yield_smoke() {
    sched_yield().expect("sched_yield");
    sched_yield().expect("sched_yield repeated");
}
