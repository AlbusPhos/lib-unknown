// SPDX-License-Identifier: MPL-2.0

//! `thread` 高层模块测试。

#![cfg(all(feature = "sys-thread", any(unix, windows)))]

use core::time::Duration;
use lib_unknown_sys::thread;

#[test]
fn sleep_yield_and_current_id() {
    let id = thread::current_id();
    assert_ne!(id.as_u64(), 0);
    assert_eq!(id, thread::current_id());

    let start = std::time::Instant::now();
    thread::sleep(Duration::from_millis(5));
    assert!(start.elapsed() >= Duration::from_millis(4));

    thread::yield_now();
    assert_ne!(id.as_u64(), 0);
}

#[test]
fn ids_differ_between_threads() {
    let main_id = thread::current_id();
    let spawned = std::thread::spawn(thread::current_id);
    let other_id = spawned.join().unwrap();
    assert_ne!(main_id, other_id);
}
