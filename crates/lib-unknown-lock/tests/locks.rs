// SPDX-License-Identifier: MPL-2.0

#![allow(missing_docs)]

use lib_unknown_lock::{LazyLock, Mutex, OnceLock, RwLock};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;

#[test]
fn once_lock_runs_initializer_once() {
    let cell = OnceLock::new();
    assert!(!cell.is_completed());
    assert_eq!(cell.get(), None);

    assert_eq!(*cell.call_once(|| 21u32 * 2), 42);
    assert_eq!(cell.get(), Some(&42));
    assert!(cell.is_completed());
    assert_eq!(*cell.wait(), 42);
    assert_eq!(cell.into_inner(), Some(42));

    let completed = OnceLock::with_value(7u8);
    assert!(completed.is_completed());
    assert_eq!(completed.get(), Some(&7));
    assert_eq!(completed.into_inner(), Some(7));
}

#[test]
fn once_lock_try_call_once_retries_after_error() {
    let cell = OnceLock::new();
    let first: Result<&u32, &str> = cell.try_call_once(|| Err("not yet"));
    assert_eq!(first, Err("not yet"));
    assert_eq!(cell.get(), None);

    let mut attempts = 0u32;
    let second = cell.try_call_once(|| {
        attempts += 1;
        Ok::<u32, &str>(attempts)
    });
    assert_eq!(second, Ok(&1));
    assert_eq!(cell.get(), Some(&1));
}

#[test]
fn once_lock_set_publishes_value_once() {
    let cell = OnceLock::new();
    assert!(!cell.is_completed());
    assert_eq!(cell.set(41u32), Ok(()));
    assert_eq!(cell.get(), Some(&41));
    assert!(cell.is_completed());

    // 已完成初始化后，再次 `set` 必须立即把所有权交还调用方。
    assert_eq!(cell.set(42u32), Err(42));
    assert_eq!(cell.get(), Some(&41));
    // 已有的值不会被后续 `call_once` 的闭包覆盖。
    assert_eq!(*cell.call_once(|| 0u32), 41);

    let completed = OnceLock::with_value(7u8);
    assert_eq!(completed.set(8u8), Err(8));
    assert_eq!(completed.get(), Some(&7));
}

#[test]
fn once_lock_wait_wakes_and_panics_after_initializer_panic() {
    use std::sync::mpsc;
    use std::time::Duration;

    let cell = Arc::new(OnceLock::new());
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let initializer = {
        let cell = Arc::clone(&cell);
        thread::spawn(move || {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = cell.call_once(|| -> u32 {
                    started_tx.send(()).expect("signal start");
                    release_rx.recv().expect("wait for release");
                    panic!("intentional panic");
                });
            }));
        })
    };

    started_rx.recv().expect("initializer should start");

    let (done_tx, done_rx) = mpsc::channel::<bool>();
    let waiter = {
        let cell = Arc::clone(&cell);
        thread::spawn(move || {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                let _ = cell.wait();
            }))
            .is_err();
            let _ = done_tx.send(panicked);
        })
    };

    // 让 waiter 进入 wait() 后再让初始化 panic。
    thread::sleep(Duration::from_millis(50));
    release_tx.send(()).expect("release initializer");
    initializer.join().expect("initializer thread");

    let panicked = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("wait() must wake and return/panic after initializer panic, not hang");
    assert!(panicked, "wait() must panic on poisoned OnceLock");
    waiter.join().expect("waiter thread");
}

#[test]
fn once_lock_wait_keeps_waiting_after_try_call_once_error() {
    use std::sync::mpsc;
    use std::time::Duration;

    let cell = Arc::new(OnceLock::new());
    let failed: Result<&u32, &str> = cell.try_call_once(|| Err("nope"));
    assert_eq!(failed, Err("nope"));

    let (done_tx, done_rx) = mpsc::channel::<u32>();
    let waiter = {
        let cell = Arc::clone(&cell);
        thread::spawn(move || {
            let value = *cell.wait();
            let _ = done_tx.send(value);
        })
    };

    thread::sleep(Duration::from_millis(50));
    assert!(
        done_rx.try_recv().is_err(),
        "wait() must keep blocking after Err return from try_call_once"
    );

    let cell2 = Arc::clone(&cell);
    thread::spawn(move || {
        let _ = cell2.call_once(|| 99u32);
    })
    .join()
    .expect("successful initializer");

    let value = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("wait() must wake after successful initialization");
    assert_eq!(value, 99);
    waiter.join().expect("waiter thread");
}

#[test]
fn once_lock_set_does_not_wait_for_running_initializer() {
    use std::sync::mpsc;

    let cell = Arc::new(OnceLock::new());
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let worker = {
        let cell = Arc::clone(&cell);
        thread::spawn(move || {
            *cell.call_once(|| {
                started_tx.send(()).expect("signal initializer start");
                release_rx.recv().expect("wait for release");
                1u32
            })
        })
    };

    // 初始化闭包已在 `RUNNING` 状态中阻塞；`set` 必须立即失败而不自旋/阻塞。
    started_rx.recv().expect("initializer should start");
    assert_eq!(cell.set(2u32), Err(2));

    release_tx.send(()).expect("release initializer");
    assert_eq!(worker.join().expect("initializer thread"), 1);
    assert_eq!(cell.get(), Some(&1));
}

#[test]
fn once_lock_set_has_single_winner_under_contention() {
    let cell = Arc::new(OnceLock::new());
    let handles: Vec<_> = (0..16u32)
        .map(|attempt| {
            let cell = Arc::clone(&cell);
            thread::spawn(move || cell.set(attempt).is_ok())
        })
        .collect();

    let winners = handles
        .into_iter()
        .map(|handle| handle.join().expect("setter thread"))
        .filter(|won| *won)
        .count();
    assert_eq!(winners, 1, "exactly one `set` must win");
    let stored = *cell.get().expect("winner should publish a value");
    assert!(stored < 16);
}

#[test]
fn once_lock_poisons_after_initializer_panic() {
    let cell = OnceLock::new();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = cell.call_once(|| -> u32 { panic!("intentional panic") });
        }))
        .is_err()
    );
    assert_eq!(cell.get(), None);
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = cell.call_once(|| 1u32);
        }))
        .is_err()
    );
}

#[test]
fn once_lock_set_panics_after_initializer_panic() {
    let cell = OnceLock::new();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = cell.call_once(|| -> u32 { panic!("intentional panic") });
        }))
        .is_err()
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = cell.set(1u32);
        }))
        .is_err()
    );
    assert_eq!(cell.get(), None);
}

#[test]
fn lazy_lock_initializes_on_first_deref() {
    let lazy = LazyLock::new(|| String::from("hello"));
    assert!(!LazyLock::is_completed(&lazy));
    assert_eq!(LazyLock::get(&lazy), None);
    assert_eq!(lazy.as_str(), "hello");
    assert!(LazyLock::is_completed(&lazy));
    assert_eq!(LazyLock::get(&lazy).map(String::as_str), Some("hello"));

    let mut mutable = LazyLock::new(|| vec![1u8, 2, 3]);
    mutable.push(4);
    assert_eq!(mutable.as_slice(), &[1, 2, 3, 4]);
}

#[test]
fn mutex_serializes_access() {
    let mut mutex = Mutex::new(0u64);
    assert!(!mutex.is_locked());
    {
        let mut guard = mutex.lock();
        *guard += 1;
        assert!(mutex.is_locked());
        assert!(mutex.try_lock().is_none());
    }
    assert!(!mutex.is_locked());
    assert_eq!(*mutex.get_mut(), 1);

    let shared = Arc::new(Mutex::new(0u64));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let shared = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..1_000 {
                *shared.lock() += 1;
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(*shared.lock(), 8_000);
    assert_eq!(Mutex::new(5u8).into_inner(), 5);
}

#[test]
fn rw_lock_supports_readers_and_writer() {
    let mut lock = RwLock::new(10u64);
    {
        let reader = lock.read();
        assert_eq!(*reader, 10);
        assert!(lock.try_write().is_none());
        let second = lock.try_read().expect("read lock should be available");
        assert_eq!(*second, 10);
    }
    {
        let mut writer = lock.write();
        *writer += 5;
        assert!(lock.try_read().is_none());
        assert!(lock.try_write().is_none());
    }
    assert_eq!(*lock.read(), 15);
    assert_eq!(*lock.get_mut(), 15);
    assert_eq!(RwLock::new(3u8).into_inner(), 3);

    let shared = Arc::new(RwLock::new(0u64));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let shared = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..500 {
                *shared.write() += 1;
            }
        }));
    }
    for _ in 0..4 {
        let shared = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..500 {
                assert!(*shared.read() <= 2_000);
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(*shared.read(), 2_000);
}

#[cfg(feature = "std")]
#[test]
fn std_locks_panic_on_poison() {
    let mutex = Mutex::new(0u8);
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _guard = mutex.lock();
            panic!("intentional panic while holding Mutex");
        }))
        .is_err()
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _guard = mutex.lock();
        }))
        .is_err()
    );

    let rwlock = RwLock::new(0u8);
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _guard = rwlock.write();
            panic!("intentional panic while holding RwLock");
        }))
        .is_err()
    );
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _guard = rwlock.read();
        }))
        .is_err()
    );
}

#[cfg(not(feature = "std"))]
#[test]
fn no_std_only_const_helpers() {
    const VALUE: u32 = 123;
    static CELL: OnceLock<u32> = OnceLock::with_value(VALUE);
    // SAFETY: `CELL` is constructed with `with_value`, so it is complete.
    let cell_value = unsafe { CELL.deref_const() };
    assert_eq!(*cell_value, VALUE);

    static LAZY: LazyLock<u32> = LazyLock::with_value(VALUE);
    // SAFETY: `LAZY` is constructed with `with_value`, so its `OnceLock` is complete.
    let lazy_value = unsafe { LAZY.deref_const() };
    assert_eq!(*lazy_value, VALUE);

    let lock = RwLock::new(1u8);
    let reader = lock.write().downgrade();
    assert_eq!(*reader, 1);
}
