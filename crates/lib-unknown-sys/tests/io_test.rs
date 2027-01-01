// SPDX-License-Identifier: MPL-2.0

//! `io` 高层模块测试。
//!
//! - 进程内用例：trait 默认实现、错误模型与标准流句柄；
//! - 动态编译用例（`lib-unknown-compiletest`）：在只启用 `"io"` 的临时工程里
//!   真实编译并运行小程序，端到端校验 `print` / `eprint` 写到进程的标准输出 /
//!   标准错误。

#![cfg(all(feature = "sys-io", any(unix, windows)))]

use std::time::Duration;

use lib_unknown_compiletest::{BatchRunner, RunnerResult, Task};
use lib_unknown_sys::io::{
    Error, ErrorKind, Read, Stderr, Stdout, Write, eprint, print, stderr, stdin, stdout,
};

// =========================================================================
// 进程内用例
// =========================================================================

#[test]
fn error_keeps_kind_and_raw_os_error() {
    let error = Error::from_raw_os_error(2);
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert_eq!(error.raw_os_error(), Some(2));

    let error = Error::new(ErrorKind::WriteZero);
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    assert_eq!(error.raw_os_error(), None);
}

#[test]
fn read_exact_over_slice() {
    let mut data = b"hello world".as_slice();
    let mut buf = [0u8; 5];
    data.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(data, b" world");
}

#[test]
fn read_exact_reports_unexpected_eof() {
    let mut data = b"hi".as_slice();
    let mut buf = [0u8; 4];
    let err = data.read_exact(&mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn write_all_over_slice() {
    let mut storage = [0u8; 6];
    let mut sink = storage.as_mut_slice();
    sink.write_all(b"abc").unwrap();
    assert_eq!(&storage[..3], b"abc");
}

#[test]
fn write_all_reports_write_zero_on_full_slice() {
    let mut storage = [0u8; 2];
    let mut sink = storage.as_mut_slice();
    let err = sink.write_all(b"abcdef").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WriteZero);
    assert_eq!(&storage, b"ab");
}

#[test]
fn standard_handles_are_writable_and_readable() {
    // 写空缓冲区不产生任何输出内容，但会真正经过 fd。
    assert_eq!(stdout().write(b"").unwrap(), 0);
    assert_eq!(stderr().write(b"").unwrap(), 0);
    assert!(stdout().flush().is_ok());

    let mut buf = [0u8; 0];
    assert_eq!(stdin().read(&mut buf).unwrap(), 0);

    // 句柄是可复制的值类型。
    let _: Stdout = stdout();
    let _: Stderr = stderr();
}

#[test]
fn print_and_eprint_accept_as_ref_bytes() {
    let array: [u8; 2] = *b"t\n";
    print("");
    print("text\n");
    print(b"text\n");
    print(&b"text\n"[..]);
    print(array);
    print(c"text\n".to_bytes());
    eprint("");
    eprint("text\n");
    eprint(b"text\n");
}

// =========================================================================
// 动态编译用例
// =========================================================================

/// 临时工程的依赖声明：指向当前 crate 的绝对路径，只启用 `"io"`。
fn sys_deps() -> String {
    format!(
        r#"lib-unknown-sys = {{ path = {:?}, default-features = false, features = ["sys-io"] }}"#,
        env!("CARGO_MANIFEST_DIR")
    )
}

/// 断言任务成功；失败时输出 `RunnerResult` 的完整诊断摘要。
fn assert_ok(tag: &str, result: &RunnerResult) {
    assert!(
        result.ok && result.system_err.is_none(),
        "任务 {tag} 失败：{result}"
    );
}

#[test]
fn print_and_eprint_reach_standard_streams() {
    let deps = sys_deps();
    let tasks = [
        Task::new(
            "print_str",
            r#"use lib_unknown_sys::io::print;

fn main() {
    print("hello\n");
}
"#,
        )
        .with_deps(deps.clone()),
        Task::new(
            "print_bytes",
            r#"use lib_unknown_sys::io::print;

fn main() {
    print(b"bytes\n");
    print(&b"slice\n"[..]);
    print([b'a', b'r', b'r', b'\n']);
}
"#,
        )
        .with_deps(deps.clone()),
        Task::new(
            "print_cstr_bytes",
            r#"use lib_unknown_sys::io::print;

fn main() {
    print(c"cstr\n".to_bytes());
}
"#,
        )
        .with_deps(deps.clone()),
        Task::new(
            "eprint",
            r#"use lib_unknown_sys::io::eprint;

fn main() {
    eprint("oops\n");
    eprint(b"err\n");
}
"#,
        )
        .with_deps(deps.clone()),
        Task::new(
            "stdout_handle",
            r#"use lib_unknown_sys::io::{Write, stdout};

fn main() {
    stdout().write_all(b"handle\n").unwrap();
}
"#,
        )
        .with_deps(deps.clone()),
        Task::new(
            "error_kind",
            r#"use lib_unknown_sys::io::{Error, ErrorKind, print};

#[cfg(unix)]
fn check() {
    // ENOENT / EINTR / EACCES / EPIPE 在 Linux 与 macOS 上取值相同。
    assert_eq!(Error::from_raw_os_error(2).kind(), ErrorKind::NotFound);
    assert_eq!(Error::from_raw_os_error(4).kind(), ErrorKind::Interrupted);
    assert_eq!(
        Error::from_raw_os_error(13).kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(Error::from_raw_os_error(32).kind(), ErrorKind::BrokenPipe);
}

#[cfg(windows)]
fn check() {
    // ERROR_FILE_NOT_FOUND / ERROR_ACCESS_DENIED / ERROR_BROKEN_PIPE / WSAEINTR。
    assert_eq!(Error::from_raw_os_error(2).kind(), ErrorKind::NotFound);
    assert_eq!(
        Error::from_raw_os_error(5).kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(Error::from_raw_os_error(109).kind(), ErrorKind::BrokenPipe);
    assert_eq!(
        Error::from_raw_os_error(10004).kind(),
        ErrorKind::Interrupted
    );
}

fn main() {
    check();
    print("mapped\n");
}
"#,
        )
        .with_deps(deps),
    ];

    let results = BatchRunner::new()
        .use_cache(true)
        .timeout(Duration::from_secs(600))
        .run(tasks);

    // 启用依赖预热缓存时，首个结果是 `init_cache`（空 `main` 的预编译）。
    assert_eq!(results.len(), 7, "结果数量不符：{results:?}");
    assert_eq!(results[0].0, "init_cache");
    assert_ok(&results[0].0, &results[0].1);

    let expected = [
        ("print_str", "hello\n", ""),
        ("print_bytes", "bytes\nslice\narr\n", ""),
        ("print_cstr_bytes", "cstr\n", ""),
        ("eprint", "", "oops\nerr\n"),
        ("stdout_handle", "handle\n", ""),
        ("error_kind", "mapped\n", ""),
    ];
    for (index, (tag, stdout, stderr)) in expected.into_iter().enumerate() {
        let (actual_tag, result) = &results[index + 1];
        assert_eq!(actual_tag, tag);
        assert_ok(tag, result);
        assert_eq!(result.stdout, stdout, "{tag} 标准输出不符：{result}");
        assert_eq!(result.stderr, stderr, "{tag} 标准错误不符：{result}");
        assert_eq!(result.exit_code, 0, "{tag} 退出码不符：{result}");
    }
}
