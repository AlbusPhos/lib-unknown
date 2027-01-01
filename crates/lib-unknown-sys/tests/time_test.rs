// SPDX-License-Identifier: MPL-2.0

//! `time` 高层模块测试：单调时钟、墙钟、算术与 fs 时间戳。

#![cfg(all(feature = "sys-time", any(unix, windows)))]

use lib_unknown_sys::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[test]
fn instant_is_monotonic_and_measures_sleep() {
    let first = Instant::now();
    let second = Instant::now();
    assert!(second >= first);
    assert!(second.as_nanos() >= first.as_nanos());

    std::thread::sleep(Duration::from_millis(5));
    assert!(first.elapsed() >= Duration::from_millis(4));
    assert!(first.saturating_duration_since(second) == Duration::ZERO);
    assert!(first.checked_duration_since(second).is_none());
}

#[test]
fn instant_arithmetic() {
    let start = Instant::now();
    let later = start + Duration::from_millis(250);
    assert_eq!(later - start, Duration::from_millis(250));

    let mut value = start;
    value += Duration::from_secs(1);
    value -= Duration::from_millis(500);
    assert_eq!(value - start, Duration::from_millis(500));
}

#[test]
fn system_time_epoch_and_arithmetic() {
    let now = SystemTime::now();
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap();
    // 2020-01-01 之后（测试机时钟应晚于该时间）。
    assert!(since_epoch > Duration::from_secs(1_577_836_800));

    let earlier = now - Duration::from_secs(10);
    assert_eq!(
        now.duration_since(earlier).unwrap(),
        Duration::from_secs(10)
    );
    assert_eq!(earlier.checked_duration_since(now), None);
    assert!(earlier.duration_since(now).is_err());

    let error = earlier.duration_since(now).unwrap_err();
    assert_eq!(error.duration(), Duration::from_secs(10));
    assert!(!error.to_string().is_empty());
}

#[cfg(all(feature = "sys-fs", unix))]
#[test]
fn fs_metadata_timestamps() {
    use lib_unknown_sys::fs;

    let path = std::ffi::CString::new(format!("target/time_test_{}_{}.txt", std::process::id(), 1))
        .unwrap();
    fs::write(&path, b"time").unwrap();
    let metadata = fs::metadata(&path).unwrap();
    assert!(metadata.modified().unwrap() > UNIX_EPOCH);
    assert!(metadata.accessed().is_ok());
    // Linux 的创建时间依赖文件系统 / statx btime，允许 Unsupported。
    match metadata.created() {
        Ok(created) => assert!(created > UNIX_EPOCH),
        Err(err) => assert_eq!(err.kind(), lib_unknown_sys::io::ErrorKind::Unsupported),
    }
    fs::remove_file(&path).unwrap();
}

#[cfg(all(feature = "sys-fs", windows))]
#[test]
fn fs_metadata_timestamps() {
    use lib_unknown_sys::fs;
    use lib_unknown_sys::os::win::path::WideStr;

    let text = format!("target\\time_test_{}.txt", std::process::id());
    let mut buffer = [0u16; 512];
    let path = WideStr::from_utf8(&text, &mut buffer).unwrap();
    fs::write(path, b"time").unwrap();
    let metadata = fs::metadata(path).unwrap();
    assert!(metadata.modified().unwrap() > UNIX_EPOCH);
    assert!(metadata.accessed().is_ok());
    assert!(metadata.created().unwrap() > UNIX_EPOCH);
    fs::remove_file(path).unwrap();
}
