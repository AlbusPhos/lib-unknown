// SPDX-License-Identifier: MPL-2.0

//! `os::unix::fs` 与 `os::unix::mm` 低层封装测试。
//!
//! 覆盖路径查询 / 切换、访问检查、目录与文件生命周期，以及 `madvise`、
//! `mlock` / `munlock`、`msync` 的真实调用。

#![cfg(all(
    feature = "sys-unix",
    any(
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
    )
))]

use core::ffi::{CStr, c_int};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use lib_unknown_errors::ErrType;
use lib_unknown_sys::os::unix::abi::AT_FDCWD;
use lib_unknown_sys::os::unix::fd::{close, ftruncate, read};
use lib_unknown_sys::os::unix::fs::{
    access, chdir, faccessat, getcwd, mkdir, open, rename, rmdir, unlink,
};
use lib_unknown_sys::os::unix::mm::{madvise, mlock, mmap, msync, munlock, munmap};
use lib_unknown_sys::os::unix::process::{exit, fork, wait4};
use lib_unknown_sys::syscall::flags;

const PAGE: usize = 4096;
const EPERM: isize = 1;
const ENOMEM: isize = 12;

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 本用例独占的临时目录；创建路径本身也经过被测 `mkdir` 封装。
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let index = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lib_unknown_sys_{tag}_{}_{index}_{nonce}",
            std::process::id()
        ));
        let c_path = cstring(&path);
        mkdir(&c_path, 0o777).expect("create temp root");
        Self { path }
    }

    fn c_path(&self) -> CString {
        cstring(&self.path)
    }

    fn join_c(&self, name: &str) -> CString {
        cstring(&self.path.join(name))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn cstring(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).expect("path must not contain NUL")
}

fn child_chdir_and_mkdir(target: &CStr, probe: &CStr) -> ! {
    let code = if chdir(target).is_err() {
        2
    } else if mkdir(probe, 0o777).is_err() {
        3
    } else {
        0
    };
    exit(code)
}

#[test]
fn getcwd_and_chdir() {
    let root = TempDir::new("cwd");
    let canonical = std::fs::canonicalize(&root.path).expect("canonicalize temp root");

    // 当前进程的 getcwd 与 std 一致，且以 NUL 结尾。
    let mut buf = vec![0u8; 8192];
    let len = getcwd(&mut buf).expect("getcwd");
    assert!(len > 0);
    assert_eq!(buf[len], 0);
    let current = std::env::current_dir().expect("current_dir");
    assert_eq!(&buf[..len], current.as_os_str().as_bytes());

    // 空缓冲区在进入系统调用前被拒绝；过小的缓冲区返回内核错误。
    let mut empty: [u8; 0] = [];
    assert_eq!(
        getcwd(&mut empty).unwrap_err().err_type(),
        ErrType::InvalidArg
    );
    let mut tiny = [0u8; 1];
    assert!(matches!(
        getcwd(&mut tiny).unwrap_err().err_type(),
        ErrType::SysCallRet(_)
    ));

    // 失败的 chdir 不改变当前工作目录。
    let missing = root.join_c("missing");
    assert!(matches!(
        chdir(&missing).unwrap_err().err_type(),
        ErrType::SysCallRet(_)
    ));
    let mut after = vec![0u8; 8192];
    let after_len = getcwd(&mut after).expect("getcwd after failed chdir");
    assert_eq!(&after[..after_len], current.as_os_str().as_bytes());

    // chdir 改变整个进程的 cwd，放在子进程中验证，避免影响并行测试。
    let target = cstring(&canonical);
    // SAFETY: 子进程仅调用裸系统调用封装（chdir/mkdir）与 exit，不触碰锁或分配器。
    let pid = unsafe { fork() }.expect("fork");
    if pid == 0 {
        child_chdir_and_mkdir(&target, c"probe");
    }
    let mut status: c_int = 0;
    // SAFETY: `status` 指向调用期间有效的栈变量，`rusage` 为空指针。
    let waited = unsafe { wait4(pid, &mut status, 0, core::ptr::null_mut()) }.expect("wait4");
    assert_eq!(waited, pid);
    assert_eq!(status, 0, "child failed to chdir and create probe");

    // 相对路径 `probe` 落在目标目录内，证明子进程 cwd 已切换。
    let probe = cstring(&canonical.join("probe"));
    access(&probe, flags::F_OK as c_int).expect("probe should exist under target dir");
    rmdir(&probe).expect("remove probe");
}

#[test]
fn path_lifecycle_and_access() {
    let root = TempDir::new("lifecycle");
    let root_c = root.c_path();
    access(&root_c, flags::F_OK as c_int).expect("temp root exists");

    let dir_a = root.join_c("dir_a");
    mkdir(&dir_a, 0o777).expect("mkdir dir_a");
    // 重复创建应失败并保留原始错误码。
    assert!(matches!(
        mkdir(&dir_a, 0o777).unwrap_err().err_type(),
        ErrType::SysCallRet(_)
    ));

    let file_a = root.path.join("dir_a").join("file_a");
    let file_a_c = cstring(&file_a);
    let fd = open(
        &file_a_c,
        flags::O_WRONLY | flags::O_CREAT | flags::O_TRUNC,
        0o600,
    )
    .expect("create file_a");
    close(fd).expect("close file_a");

    access(
        &file_a_c,
        (flags::F_OK | flags::R_OK | flags::W_OK) as c_int,
    )
    .expect("access file_a");
    faccessat(AT_FDCWD, &file_a_c, flags::F_OK as c_int, 0).expect("faccessat file_a");

    let missing = root.join_c("missing");
    assert!(matches!(
        access(&missing, flags::F_OK as c_int)
            .unwrap_err()
            .err_type(),
        ErrType::SysCallRet(_)
    ));
    assert!(matches!(
        faccessat(AT_FDCWD, &missing, flags::F_OK as c_int, 0)
            .unwrap_err()
            .err_type(),
        ErrType::SysCallRet(_)
    ));

    let file_b = root.path.join("dir_a").join("file_b");
    let file_b_c = cstring(&file_b);
    rename(&file_a_c, &file_b_c).expect("rename file_a -> file_b");
    assert!(access(&file_a_c, flags::F_OK as c_int).is_err());
    access(&file_b_c, flags::F_OK as c_int).expect("file_b exists");

    unlink(&file_b_c).expect("unlink file_b");
    assert!(access(&file_b_c, flags::F_OK as c_int).is_err());

    // 非空目录不能删除。
    let nested = root.path.join("dir_a").join("keep");
    let nested_c = cstring(&nested);
    let fd = open(
        &nested_c,
        flags::O_WRONLY | flags::O_CREAT | flags::O_TRUNC,
        0o600,
    )
    .expect("create nested file");
    close(fd).expect("close nested file");
    assert!(matches!(
        rmdir(&dir_a).unwrap_err().err_type(),
        ErrType::SysCallRet(_)
    ));
    unlink(&nested_c).expect("unlink nested file");

    rmdir(&dir_a).expect("rmdir dir_a");
    assert!(access(&dir_a, flags::F_OK as c_int).is_err());
    rmdir(&root_c).expect("rmdir temp root");
}

#[test]
fn anonymous_mapping_madvise_and_lock() {
    // SAFETY: 匿名私有映射不覆盖任何既有映射，返回区间由本用例独占管理。
    let ptr = unsafe {
        mmap(
            core::ptr::null_mut(),
            PAGE,
            flags::PROT_READ | flags::PROT_WRITE,
            flags::MAP_PRIVATE | flags::MAP_ANONYMOUS,
            -1,
            0,
        )
    }
    .expect("mmap anonymous page");

    // SAFETY: `ptr` 指向本用例独占的可写映射区间。
    unsafe { ptr.write(0x5a) };
    // SAFETY: `ptr` 指向本用例独占的有效映射区间。
    assert_eq!(unsafe { ptr.read() }, 0x5a);

    // 非法建议值应被内核拒绝。
    // SAFETY: 区间有效；故意传入非法 advice 校验内核错误路径。
    let invalid = unsafe { madvise(ptr, PAGE, usize::MAX) };
    assert!(matches!(
        invalid.unwrap_err().err_type(),
        ErrType::SysCallRet(_)
    ));

    // SAFETY: 区间为本用例独占的匿名映射，不再依赖其中旧内容。
    unsafe { madvise(ptr, PAGE, flags::MADV_DONTNEED) }.expect("madvise MADV_DONTNEED");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: 映射区间仍有效；Linux 私有匿名页在 MADV_DONTNEED 后按需清零。
        assert_eq!(unsafe { ptr.read() }, 0);
    }

    // mlock 可能受容器 / RLIMIT_MEMLOCK 限制而返回 EPERM/ENOMEM；仅在成功时验证配对。
    // SAFETY: 区间有效且地址加法不溢出。
    match unsafe { mlock(ptr, PAGE) } {
        Ok(()) => {
            // SAFETY: 区间与刚锁定的范围一致，且仍处于映射状态。
            unsafe { munlock(ptr, PAGE) }.expect("munlock locked range");
        }
        Err(error) => match error.err_type() {
            ErrType::SysCallRet(EPERM | ENOMEM) => {}
            other => panic!("unexpected mlock error: {other:?}"),
        },
    }

    // SAFETY: 区间来自本方 `mmap`，且不再存在任何引用。
    unsafe { munmap(ptr, PAGE) }.expect("munmap anonymous page");
}

#[test]
fn file_backed_mmap_and_msync() {
    let root = TempDir::new("msync");
    let file = root.path.join("mapped.bin");
    let file_c = cstring(&file);
    let fd = open(
        &file_c,
        flags::O_RDWR | flags::O_CREAT | flags::O_TRUNC,
        0o600,
    )
    .expect("open mapped file");
    ftruncate(fd, PAGE as u64).expect("ftruncate mapped file");

    // SAFETY: `fd` 已扩展到一页，MAP_SHARED 映射由本用例独占管理。
    let ptr = unsafe {
        mmap(
            core::ptr::null_mut(),
            PAGE,
            flags::PROT_READ | flags::PROT_WRITE,
            flags::MAP_SHARED,
            fd,
            0,
        )
    }
    .expect("mmap file page");

    // SAFETY: `ptr` 指向本用例独占的有效共享映射。
    unsafe { ptr.write(0x3c) };
    // SAFETY: 映射页对齐、长度为一页，且为本用例建立的有效映射。
    unsafe { msync(ptr, PAGE, flags::MS_SYNC) }.expect("msync MS_SYNC");

    let mut byte = [0u8; 1];
    assert_eq!(read(fd, &mut byte).expect("read back"), 1);
    assert_eq!(byte[0], 0x3c);

    // SAFETY: 区间来自本方 `mmap`，解除后不再访问。
    unsafe { munmap(ptr, PAGE) }.expect("munmap file page");
    close(fd).expect("close mapped file");
    unlink(&file_c).expect("unlink mapped file");
}
