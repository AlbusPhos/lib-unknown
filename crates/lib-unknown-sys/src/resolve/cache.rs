// SPDX-License-Identifier: MPL-2.0

//! 进程内符号解析缓存（默认 48 槽位，支持 `sys-cache-{48,64,96,128}`、LRU + `u32` 原子计数）。
//!
//! 供 `unix` 与 `win` 的 `resolve` 共享：
//! - 全部使用标准原子类型实现，零 `unsafe`、零堆分配、零 `.data` 体积（全零放 `.bss`）；
//! - 读路径无锁（per-slot seqlock），杜绝键与函数指针的撕裂读取（torn read）；
//! - 写路径使用非阻塞 try-lock，避免在信号处理或重入场景下死锁；
//! - 使用 `u32` 原子计数器作为逻辑时钟，以 `now.wrapping_sub(last_used)` 计算空闲年龄，
//!   天然兼容 `u32` 计数器回绕；
//! - 所有非零解析结果均会写入缓存，调用方禁止手动卸载（`dlclose` / `FreeLibrary`）
//!   已解析出符号的动态链接库。

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

/// 缓存槽位数量（默认 48；同时启用多个 `sys-cache-*` 特性时取最大值）。
const CACHE_SLOTS: usize = if cfg!(feature = "sys-cache-128") {
    128
} else if cfg!(feature = "sys-cache-96") {
    96
} else if cfg!(feature = "sys-cache-64") {
    64
} else {
    48
};

/// 全局符号解析缓存实例。
static GLOBAL_CACHE: SymbolCache<CACHE_SLOTS> = SymbolCache::new();

/// 单个缓存槽位。
struct Slot {
    /// 序列版本号：偶数为稳定状态，奇数为写入中。
    seq: AtomicU32,
    /// 最近一次命中或写入时的逻辑时间戳（来自 `SymbolCache::clock`）。
    last_used: AtomicU32,
    /// 符号名 128 位指纹低 64 位（`hash_lo == 0 && hash_hi == 0` 表示空槽位）。
    hash_lo: AtomicU64,
    /// 符号名 128 位指纹高 64 位。
    hash_hi: AtomicU64,
    /// 解析得到的非零符号地址。
    addr: AtomicUsize,
}

impl Slot {
    const fn empty() -> Self {
        Self {
            seq: AtomicU32::new(0),
            last_used: AtomicU32::new(0),
            hash_lo: AtomicU64::new(0),
            hash_hi: AtomicU64::new(0),
            addr: AtomicUsize::new(0),
        }
    }
}

/// 固定容量 `N` 的无锁读、LRU 淘汰符号缓存。
struct SymbolCache<const N: usize> {
    /// 单调递增的 `u32` 原子逻辑时钟。
    clock: AtomicU32,
    /// 写路径互斥标志（仅保护插入与淘汰，读路径完全无锁）。
    write_lock: AtomicBool,
    /// 固定容量槽位数组。
    slots: [Slot; N],
}

impl<const N: usize> SymbolCache<N> {
    const fn new() -> Self {
        Self {
            clock: AtomicU32::new(1),
            write_lock: AtomicBool::new(false),
            slots: [const { Slot::empty() }; N],
        }
    }

    /// 递增并返回当前逻辑时钟值。
    #[inline]
    fn tick(&self) -> u32 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    /// 无锁查询指定 128 位指纹；命中时更新该槽位的 `last_used` 计数并返回地址。
    #[poly(inline = 0.3)]
    fn lookup(&self, lo: u64, hi: u64) -> Option<usize> {
        for slot in &self.slots {
            let seq1 = slot.seq.load(Ordering::Acquire);
            if seq1 & 1 != 0 {
                continue;
            }
            let s_lo = slot.hash_lo.load(Ordering::Relaxed);
            let s_hi = slot.hash_hi.load(Ordering::Relaxed);
            if s_lo != lo || s_hi != hi {
                continue;
            }
            let addr = slot.addr.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let seq2 = slot.seq.load(Ordering::Relaxed);

            if seq1 == seq2 && addr != 0 {
                slot.last_used.store(self.tick(), Ordering::Relaxed);
                return Some(addr);
            }
        }
        None
    }

    /// 将 `(lo, hi) -> addr` 写入缓存；若槽位已满，按 LRU 淘汰最久未使用的槽位。
    ///
    /// 若写锁正被其他线程占用则直接放弃写入，保证绝不阻塞或死锁。
    #[poly(inline = 0.2, cold = 0.15)]
    fn insert(&self, lo: u64, hi: u64, addr: usize) {
        if addr == 0 {
            return;
        }
        if self
            .write_lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let now = self.tick();
        let mut target_idx = 0usize;
        let mut oldest_age = 0u32;
        let mut found_empty = false;

        for (idx, slot) in self.slots.iter().enumerate() {
            let s_lo = slot.hash_lo.load(Ordering::Relaxed);
            let s_hi = slot.hash_hi.load(Ordering::Relaxed);

            // 若并发情况下已被写入同一符号，直接刷新时间戳并退出。
            if s_lo == lo && s_hi == hi {
                slot.last_used.store(now, Ordering::Relaxed);
                self.write_lock.store(false, Ordering::Release);
                return;
            }

            if !found_empty {
                if s_lo == 0 && s_hi == 0 {
                    target_idx = idx;
                    found_empty = true;
                } else {
                    let last = slot.last_used.load(Ordering::Relaxed);
                    // 并发 `lookup` 可能在 `now` 采样之后写入更大的 `last_used`；
                    // 用有符号差值截断为 0，避免回绕成 `u32::MAX` 误淘汰刚命中的热槽位。
                    let age = (now.wrapping_sub(last) as i32).max(0) as u32;
                    if idx == 0 || age > oldest_age {
                        oldest_age = age;
                        target_idx = idx;
                    }
                }
            }
        }

        let slot = &self.slots[target_idx];
        let seq = slot.seq.load(Ordering::Relaxed);
        // 置为奇数，通知并发读线程该槽位正在更新。
        slot.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);

        slot.hash_lo.store(lo, Ordering::Relaxed);
        slot.hash_hi.store(hi, Ordering::Relaxed);
        slot.addr.store(addr, Ordering::Relaxed);
        slot.last_used.store(now, Ordering::Relaxed);

        // 置回偶数并发布上述所有字段写入。
        slot.seq.store(seq.wrapping_add(2), Ordering::Release);
        self.write_lock.store(false, Ordering::Release);
    }

    /// 先查缓存，未命中则调用 `resolve_fn` 解析并将所有非零结果写入缓存。
    #[poly(inline = 0.3)]
    fn get_or_insert(
        &self,
        name: &[u8],
        resolve_fn: impl FnOnce() -> Option<usize>,
    ) -> Option<usize> {
        if name.is_empty() {
            return None;
        }
        let (lo, hi) = fingerprint(name);
        if let Some(addr) = self.lookup(lo, hi) {
            return Some(addr);
        }
        let addr = resolve_fn()?;
        if addr == 0 {
            return None;
        }
        self.insert(lo, hi, addr);
        Some(addr)
    }
}

/// 计算符号名的双路独立 64 位指纹（共 128 位），并保证返回值不为 `(0, 0)`。
#[poly(inline = 0.4)]
fn fingerprint(name: &[u8]) -> (u64, u64) {
    // 通道 1：FNV-1a 64-bit
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    // 通道 2：不同种子与乘数的独立混合链
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15 ^ (name.len() as u64);

    for &b in name {
        let v = u64::from(b);
        h1 ^= v;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);

        h2 = h2.rotate_left(7) ^ v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h2 = h2.wrapping_mul(0x94d0_49bb_1331_11eb);
    }

    // 终态雪崩混合
    h1 ^= h1 >> 33;
    h1 = h1.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h1 ^= h1 >> 33;

    h2 ^= h2 >> 30;
    h2 = h2.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h2 ^= h2 >> 27;

    if h1 == 0 && h2 == 0 {
        h1 = 1;
    }
    (h1, h2)
}

/// 在全局 LRU 缓存中查找符号地址；未命中时执行 `resolve_fn` 并始终缓存非零结果。
#[poly(inline = 0.3)]
pub(crate) fn get_or_insert(
    name: &[u8],
    resolve_fn: impl FnOnce() -> Option<usize>,
) -> Option<usize> {
    GLOBAL_CACHE.get_or_insert(name, resolve_fn)
}

#[cfg(test)]
mod tests {
    use super::{SymbolCache, fingerprint};
    use core::sync::atomic::Ordering;

    #[test]
    fn caches_hit_and_skips_resolver() {
        let cache = SymbolCache::<4>::new();
        let mut calls = 0usize;

        let a = cache.get_or_insert(b"getpid", || {
            calls += 1;
            Some(0x1000)
        });
        let b = cache.get_or_insert(b"getpid", || {
            calls += 1;
            Some(0x2000)
        });

        assert_eq!(a, Some(0x1000));
        assert_eq!(b, Some(0x1000));
        assert_eq!(calls, 1);
    }

    #[test]
    fn evicts_least_recently_used_slot() {
        let cache = SymbolCache::<3>::new();

        assert_eq!(cache.get_or_insert(b"sym_a", || Some(0x10)), Some(0x10));
        assert_eq!(cache.get_or_insert(b"sym_b", || Some(0x20)), Some(0x20));
        assert_eq!(cache.get_or_insert(b"sym_c", || Some(0x30)), Some(0x30));

        // 命中 `sym_a`，使其变为最新，此时 `sym_b` 是最久未使用的槽位。
        assert_eq!(cache.get_or_insert(b"sym_a", || Some(0x99)), Some(0x10));

        // 插入 `sym_d` 应淘汰 `sym_b`。
        assert_eq!(cache.get_or_insert(b"sym_d", || Some(0x40)), Some(0x40));

        // `sym_a` / `sym_c` / `sym_d` 仍在缓存中，不会触发回调。
        assert_eq!(cache.get_or_insert(b"sym_a", || None), Some(0x10));
        assert_eq!(cache.get_or_insert(b"sym_c", || None), Some(0x30));
        assert_eq!(cache.get_or_insert(b"sym_d", || None), Some(0x40));

        // `sym_b` 已被淘汰，再次查询会触发回调。
        let mut reloaded = false;
        let b = cache.get_or_insert(b"sym_b", || {
            reloaded = true;
            Some(0x22)
        });
        assert!(reloaded);
        assert_eq!(b, Some(0x22));
    }

    #[test]
    fn handles_u32_clock_wraparound() {
        let cache = SymbolCache::<2>::new();
        // 将时钟拨到接近 `u32::MAX` 边界，测试回绕后的 LRU 淘汰。
        cache.clock.store(u32::MAX - 1, Ordering::Relaxed);

        assert_eq!(cache.get_or_insert(b"old", || Some(0x1)), Some(0x1)); // tick = MAX - 1
        assert_eq!(cache.get_or_insert(b"mid", || Some(0x2)), Some(0x2)); // tick = MAX
        // 插入第 3 个时 clock 回绕到 0，应淘汰 `old`（age = 2 > 1）。
        assert_eq!(cache.get_or_insert(b"new", || Some(0x3)), Some(0x3));

        assert_eq!(cache.get_or_insert(b"mid", || None), Some(0x2));
        assert_eq!(cache.get_or_insert(b"new", || None), Some(0x3));
        assert_eq!(cache.get_or_insert(b"old", || None), None);
    }

    #[test]
    fn does_not_evict_slot_with_newer_concurrent_timestamp() {
        let cache = SymbolCache::<2>::new();
        assert_eq!(cache.get_or_insert(b"hot", || Some(0x1)), Some(0x1));
        assert_eq!(cache.get_or_insert(b"cold", || Some(0x2)), Some(0x2));

        // 模拟并发 `lookup` 在 `insert` 采样 `now` 之后把 `hot` 的 `last_used` 更新得更大。
        let future_ts = cache.clock.load(Ordering::Relaxed).wrapping_add(10);
        cache.slots[0].last_used.store(future_ts, Ordering::Relaxed);

        assert_eq!(cache.get_or_insert(b"new", || Some(0x3)), Some(0x3));
        assert_eq!(cache.get_or_insert(b"hot", || None), Some(0x1));
        assert_eq!(cache.get_or_insert(b"cold", || None), None);
    }

    #[test]
    fn selects_largest_enabled_cache_slot_count() {
        let expected = if cfg!(feature = "sys-cache-128") {
            128
        } else if cfg!(feature = "sys-cache-96") {
            96
        } else if cfg!(feature = "sys-cache-64") {
            64
        } else {
            48
        };
        assert_eq!(super::CACHE_SLOTS, expected);
        assert_eq!(super::GLOBAL_CACHE.slots.len(), expected);
    }

    #[test]
    fn ignores_empty_and_zero_and_contended_write() {
        let cache = SymbolCache::<2>::new();

        assert_eq!(cache.get_or_insert(b"", || Some(0x1)), None);
        assert_eq!(cache.get_or_insert(b"zero", || Some(0)), None);
        assert_eq!(cache.get_or_insert(b"none", || None), None);

        // 模拟写锁被占用：不应阻塞，仍返回解析结果，只是本次跳过缓存写入。
        cache.write_lock.store(true, Ordering::Relaxed);
        assert_eq!(cache.get_or_insert(b"busy", || Some(0x55)), Some(0x55));
        cache.write_lock.store(false, Ordering::Relaxed);

        let (lo, hi) = fingerprint(b"busy");
        assert!(cache.lookup(lo, hi).is_none());
    }
}
