// SPDX-License-Identifier: MPL-2.0

//! 运行时状态锁与单向熔断（纯状态机）。
//!
//! 本模块只提供状态机与不透明令牌校验，不包含探针采集、崩溃处置或任务调度：
//! 调用方在检查点调用 [`RuntimeLock::advance`](crate::runtime_lock::RuntimeLock::advance) /
//! [`RuntimeLock::advance_checked`](crate::runtime_lock::RuntimeLock::advance_checked)
//! 注入新鲜探针令牌，在高频门禁处调用 [`RuntimeLock::fast_check`](crate::runtime_lock::RuntimeLock::fast_check) 做只读判断，
//! 或用 [`RuntimeLock::status`](crate::runtime_lock::RuntimeLock::status) 区分 `Unprimed` / `Active` / `Fused` / `Tampered` /
//! `Contended` / `Poisoned` 后自行决定重试或终态处置。
//!
//! `status` / `fast_check` / `is_primed` 为纯只读路径：只执行原子读取、结构 hash
//! 校验与令牌 `verify`，不会调用 `mask`、不会修改全局 nonce，也不执行不透明谓词。

use crate::{cfg_if, cfg_match, const_random, opaque_false_fast, token_and, verify};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use lib_unknown_crypto::core::mix2612183::mix64_2612183;
use lib_unknown_lock::Mutex;
use lib_unknown_polymorphism::poly;

/// 单个副本读取失败后的重试次数。
const SNAPSHOT_RETRIES: usize = 64;
/// `(cur, rec)` 快照对读取失败后的重试次数。
const SNAPSHOT_PAIR_RETRIES: usize = 64;

/// 生命周期阶段（存入 `Slot.phase` 并参与 hash 校验）。
const PHASE_UNPRIMED: u64 = 0;
const PHASE_ACTIVE: u64 = 1;
const PHASE_FUSED: u64 = 2;

/// 创世快照的上一帧 hash 占位值。
const GENESIS_HASH: u64 = 0;

/// 运行时锁的状态快照。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
#[non_exhaustive]
pub enum LockState {
    /// 双副本结构合法，但尚未完成首次 `advance`（未 priming，fail-closed）。
    Unprimed,
    /// 双副本结构合法且处于放行状态。
    Active,
    /// 已进入单向熔断状态；在 API 顺序下不可恢复为 `Active`。
    Fused,
    /// 双副本结构不变量、hash 链、令牌或 phase-token 一致性校验失败。
    Tampered,
    /// 快照读取在有限重试内未获得一致视图（瞬态竞争，可稍后重试）。
    Contended,
    /// 发布阶段异常退出或单写者不变量被破坏后的 fail-closed 状态。
    Poisoned,
}

impl LockState {
    /// 是否属于可稍后重试的瞬态状态（仅 [`LockState::Contended`]）。
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Contended)
    }
}

/// 双副本中单个快照槽位的完整快照。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Snapshot {
    c1: u64,
    c2: u64,
    phase: u64,
    token: u64,
    prev_hash: u64,
    hash: u64,
}

/// 双副本中的单个快照槽位（seqlock 写保护）。
struct Slot {
    /// 偶数表示稳定态，奇数表示写入中。
    seq: AtomicU64,
    c1: AtomicU64,
    c2: AtomicU64,
    phase: AtomicU64,
    token: AtomicU64,
    prev_hash: AtomicU64,
    hash: AtomicU64,
}

impl Slot {
    fn new(snap: Snapshot) -> Self {
        Self {
            seq: AtomicU64::new(0),
            c1: AtomicU64::new(snap.c1),
            c2: AtomicU64::new(snap.c2),
            phase: AtomicU64::new(snap.phase),
            token: AtomicU64::new(snap.token),
            prev_hash: AtomicU64::new(snap.prev_hash),
            hash: AtomicU64::new(snap.hash),
        }
    }

    /// 单次一致性读取：`seq` 为奇数或读取期间发生变化时返回 `None`。
    ///
    /// 内存序说明：payload 读取使用 `Acquire`，与写者 `write_locked` 的 `Release`
    /// 写入配对；读者读到任意新字段都会令此前的 odd `seq` 写同步到本线程，从而令
    /// 后续第二次 `seq` 读取无法仍等于旧偶数值。不要将 payload 读取降为 `Relaxed`。
    fn load_stable(&self) -> Option<Snapshot> {
        let s1 = self.seq.load(Ordering::Acquire);
        let snap = Snapshot {
            c1: self.c1.load(Ordering::Acquire),
            c2: self.c2.load(Ordering::Acquire),
            phase: self.phase.load(Ordering::Acquire),
            token: self.token.load(Ordering::Acquire),
            prev_hash: self.prev_hash.load(Ordering::Acquire),
            hash: self.hash.load(Ordering::Acquire),
        };
        let s2 = self.seq.load(Ordering::Acquire);
        if s1 & 1 == 0 && s1 == s2 {
            Some(snap)
        } else {
            None
        }
    }

    /// 带有限重试的无锁一致性快照读取（仅用于读路径）。
    fn snapshot(&self) -> Option<Snapshot> {
        for _ in 0..SNAPSHOT_RETRIES {
            if let Some(snap) = self.load_stable() {
                return Some(snap);
            }
            core::hint::spin_loop();
        }
        None
    }

    /// 写者持有 `seq` 奇数时更新槽位负载。
    ///
    /// 内存序说明：全部 payload 写必须保持 `Release`（与读者 `Acquire` 读取配对），
    /// 且 `seq` 置奇后由 `SeqWriteGuard::begin` 的 `Release` fence 提供 StoreStore
    /// 排序；若改为 `Relaxed`，必须保留该 fence 并重新审查读写协议。
    fn write_locked(&self, snap: Snapshot) {
        self.c1.store(snap.c1, Ordering::Release);
        self.c2.store(snap.c2, Ordering::Release);
        self.phase.store(snap.phase, Ordering::Release);
        self.token.store(snap.token, Ordering::Release);
        self.prev_hash.store(snap.prev_hash, Ordering::Release);
        self.hash.store(snap.hash, Ordering::Release);
    }
}

/// `seq` 奇数写锁的 RAII 守卫。
///
/// `commit` 正常发布；若守卫在未提交状态下被 Drop（异常/panic 展开），
/// 会先将实例标记为 poisoned，再把 `seq` 恢复为偶数，确保后续推进不会在
/// 奇数 `seq` 上无限自旋。
struct SeqWriteGuard<'a> {
    slot: &'a Slot,
    base: u64,
    committed: bool,
    poisoned: &'a AtomicBool,
}

impl<'a> SeqWriteGuard<'a> {
    /// 尝试将 `slot.seq` 从偶数 CAS 为奇数；任一异常（非偶数/CAS 失败）返回 `None`。
    fn begin(slot: &'a Slot, poisoned: &'a AtomicBool) -> Option<Self> {
        let s = slot.seq.load(Ordering::Acquire);
        let is_even = (s & 1 == 0) as usize;
        let result = cfg_if!(
            is_even,
            {
                slot.seq
                    .compare_exchange(s, s.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
            },
            { Err(s) }
        );
        cfg_match!(result, {
            Ok(_) => {
                // 显式 StoreStore 顺序：确保 odd seq 在后续 payload 写入可见之前可见；
                // 与 payload Release/Acquire 配合，并在未来 payload 改为 Relaxed 时仍然成立。
                fence(Ordering::Release);
                Some(Self {
                    slot,
                    base: s,
                    committed: false,
                    poisoned,
                })
            },
            Err(_) => None,
        })
    }

    /// 正常提交：CAS `seq` 从 `base + 1` 恢复为 `base + 2`（偶数）。
    ///
    /// 若单写者不变量已被破坏（CAS 失败），不覆盖外来 `seq`，直接置 poisoned
    /// 保持 fail-closed。
    fn commit(mut self) {
        let expected = self.base.wrapping_add(1);
        let next = self.base.wrapping_add(2);
        let ok = self
            .slot
            .seq
            .compare_exchange(expected, next, Ordering::Release, Ordering::Acquire)
            .is_ok();
        if !ok {
            self.poisoned.store(true, Ordering::Release);
        }
        self.committed = true;
    }
}

impl Drop for SeqWriteGuard<'_> {
    fn drop(&mut self) {
        let poisoned = self.poisoned;
        let slot = self.slot;
        let base = self.base;
        let _ = cfg_if!(
            !self.committed,
            {
                // 先置 poisoned（fail-closed），再恢复偶数 seq。读者在读取快照后还会
                // 复检 poisoned（见 evaluate/classify）：若其快照读取观察到了此处恢复的
                // 偶数 seq，Release/Acquire 同步会令随后的 poisoned 复检读到 true。
                poisoned.store(true, Ordering::Release);
                slot.seq.store(base.wrapping_add(2), Ordering::Release);
                true
            },
            { false }
        );
    }
}

/// 双副本不透明令牌锁与单向熔断器。
///
/// 实例不依赖全局状态，可通过 [`RuntimeLock::new`] 注入确定性种子（测试/多实例），
/// 或通过 [`RuntimeLock::new_random`] 使用库内调用点的编译期随机种子。
pub struct RuntimeLock {
    cur: Slot,
    rec: Slot,
    advance_lock: Mutex<()>,
    poisoned: AtomicBool,
    seed: u64,
}

impl RuntimeLock {
    /// 使用给定种子构造处于 `Unprimed` 状态的锁；种子会被规范化为奇数，且不作为安全参数。
    #[poly]
    pub fn new(seed: u64) -> Self {
        let seed = seed | 1;

        // 初始化 rec 为第 0 步基线快照（Unprimed，false 令牌）。
        let rec_c1 = seed;
        let rec_c2 = seed.wrapping_add(seed);
        let rec_token = opaque_false_fast!();
        let rec_prev_hash = GENESIS_HASH;
        let rec_hash = Self::hash(rec_c1, rec_c2, PHASE_UNPRIMED, rec_token, rec_prev_hash);
        let rec = Snapshot {
            c1: rec_c1,
            c2: rec_c2,
            phase: PHASE_UNPRIMED,
            token: rec_token,
            prev_hash: rec_prev_hash,
            hash: rec_hash,
        };

        // 初始化 cur 领先 rec 1 步，同为 Unprimed / false 令牌。
        let cur_c1 = rec_c1.wrapping_add(1);
        let cur_c2 = rec_c2.wrapping_add(1);
        let cur_token = opaque_false_fast!();
        let cur_prev_hash = rec_hash;
        let cur_hash = Self::hash(cur_c1, cur_c2, PHASE_UNPRIMED, cur_token, cur_prev_hash);
        let cur = Snapshot {
            c1: cur_c1,
            c2: cur_c2,
            phase: PHASE_UNPRIMED,
            token: cur_token,
            prev_hash: cur_prev_hash,
            hash: cur_hash,
        };

        Self {
            cur: Slot::new(cur),
            rec: Slot::new(rec),
            advance_lock: Mutex::new(()),
            poisoned: AtomicBool::new(false),
            seed,
        }
    }

    /// 使用库内调用点的编译期随机种子构造锁。
    ///
    /// 同一构建中所有通过该函数创建的实例共享同一调用点种子；需要区分实例时请
    /// 使用 [`RuntimeLock::new`] 显式传入不同种子（种子本身不是安全参数）。
    #[poly]
    pub fn new_random() -> Self {
        Self::new(const_random!() | 1)
    }

    #[inline]
    fn hash(c1: u64, c2: u64, phase: u64, token: u64, prev_hash: u64) -> u64 {
        let mixed = (c1.rotate_left(13)
            ^ c2.rotate_right(17)
            ^ phase.rotate_left(29)
            ^ token
            ^ prev_hash.rotate_left(7))
        .wrapping_mul(
            c1.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(c2.rotate_left(29))
                .wrapping_add(phase.wrapping_mul(0xBF58_476D_1CE4_E5B9))
                .wrapping_add(token.rotate_right(7))
                .wrapping_add(prev_hash.rotate_right(11))
                | 1,
        );
        mix64_2612183(mixed)
    }

    /// 校验令牌完整性及其布尔值与 phase 的预期一致性。
    #[inline]
    fn token_for_phase_ok(phase: u64, token: u64) -> bool {
        let expected = match phase {
            PHASE_ACTIVE => true,
            PHASE_UNPRIMED | PHASE_FUSED => false,
            _ => return false,
        };
        matches!(verify(token), Ok((is_true, _)) if is_true == expected)
    }

    /// 校验双副本结构不变量：计数器差值、双副本步进关系、`prev_hash` 链式衔接、
    /// phase 单调性、相邻帧 hash、令牌完整性及 phase-token 一致性。
    ///
    /// 说明：hash 链仅用于检测非一致性写入与单快照破坏，不是密钥 MAC；同时恢复
    /// 整对历史 `(cur, rec)` 快照仍可通过检查（参见安全性边界文档）。
    fn structure_ok(&self, cur: Snapshot, rec: Snapshot) -> bool {
        let seed = self.seed;
        cur.c2.wrapping_sub(cur.c1) == seed
            && rec.c2.wrapping_sub(rec.c1) == seed
            && cur.c1 == rec.c1.wrapping_add(1)
            && cur.c2 == rec.c2.wrapping_add(1)
            && cur.prev_hash == rec.hash
            && (rec.c1 != seed || rec.prev_hash == GENESIS_HASH)
            && rec.phase <= cur.phase
            && cur.phase <= PHASE_FUSED
            && cur.hash == Self::hash(cur.c1, cur.c2, cur.phase, cur.token, cur.prev_hash)
            && rec.hash == Self::hash(rec.c1, rec.c2, rec.phase, rec.token, rec.prev_hash)
            && Self::token_for_phase_ok(cur.phase, cur.token)
            && Self::token_for_phase_ok(rec.phase, rec.token)
    }

    /// 对一组令牌聚合并要求还原结果为真（仅写路径使用；读路径不调用 `mask`）。
    #[poly(cold = 0.0)]
    fn try_aggregate(tokens: &[u64]) -> Option<u64> {
        token_and(tokens).ok().and_then(|tok| {
            verify(tok)
                .ok()
                .filter(|(is_true, _)| *is_true)
                .map(|_| tok)
        })
    }

    /// 读取一致的 `(cur, rec)` 快照对。
    ///
    /// 写者持有 `cur` 奇数 `seq` 覆盖整个发布窗口（先 `cur` 后 `rec`，先归档 `rec`
    /// 再发布 `cur`），因此跨越一次 `advance` 的 `(cur_old, rec_new)` 组合会因
    /// `cur.seq` 为奇数或复读 `cur` 发生变化而被排除；有限重试耗尽返回 `None`
    /// （由调用方映射为 `Contended`）。
    fn snapshot_pair(&self) -> Option<(Snapshot, Snapshot)> {
        for _ in 0..SNAPSHOT_PAIR_RETRIES {
            if let (Some(cur1), Some(rec), Some(cur2)) = (
                self.cur.snapshot(),
                self.rec.snapshot(),
                self.cur.snapshot(),
            ) && cur1 == cur2
            {
                return Some((cur2, rec));
            }
            core::hint::spin_loop();
        }
        None
    }

    /// 写者持有 `advance_lock` 时读取稳定双副本（无合法并发写者；失败即异常）。
    fn read_stable_pair(&self) -> Option<(Snapshot, Snapshot)> {
        let rec = self.rec.load_stable();
        let cur = self.cur.load_stable();
        rec.zip(cur).map(|(rec, cur)| (cur, rec))
    }

    /// 对单个一致快照对计算状态（纯只读，不签发令牌）。
    fn evaluate_snapshot(&self, cur: Snapshot, rec: Snapshot) -> LockState {
        if !self.structure_ok(cur, rec) {
            return LockState::Tampered;
        }
        match cur.phase {
            PHASE_UNPRIMED => LockState::Unprimed,
            PHASE_ACTIVE => LockState::Active,
            PHASE_FUSED => LockState::Fused,
            _ => LockState::Tampered,
        }
    }

    /// 对已取得或缺失的快照对归并状态，并复检 `poisoned`。
    ///
    /// 复检用于消除“读者先读到 `poisoned == false`，随后写者 Drop 置 poisoned 并
    /// 恢复偶数 seq，读者再读到旧稳定快照”的竞争窗口：若读者观察到了恢复后的偶数
    /// seq，`Release`/`Acquire` 同步保证第二次 `poisoned` 读取看到 `true`。
    fn classify(&self, pair: Option<(Snapshot, Snapshot)>) -> LockState {
        let state = match pair {
            None => LockState::Contended,
            Some((cur, rec)) => self.evaluate_snapshot(cur, rec),
        };
        if self.poisoned.load(Ordering::Acquire) {
            LockState::Poisoned
        } else {
            state
        }
    }

    /// 内部只读检查。
    fn evaluate(&self) -> LockState {
        if self.poisoned.load(Ordering::Acquire) {
            return LockState::Poisoned;
        }
        let pair = self.snapshot_pair();
        self.classify(pair)
    }

    /// 返回当前状态快照（纯只读，无全局副作用）。
    ///
    /// 仅 [`LockState::Contended`] 属于瞬态竞争、可稍后重试；`Fused` / `Tampered` /
    /// `Poisoned` 均为 fail-closed 终态，`Unprimed` 尚未完成首次推进。
    pub fn status(&self) -> LockState {
        self.evaluate()
    }

    /// 只读门禁判断（严格 fail-closed）：等价于 `status() == LockState::Active`。
    ///
    /// 未 priming（`Unprimed`）、瞬态竞争（`Contended`）、写者异常中毒（`Poisoned`）、
    /// 已熔断、篡改或结构异常均返回 `false`。需要区分“瞬态竞争可重试”与永久终态
    /// 时请改用 [`RuntimeLock::status`]。
    #[must_use]
    #[inline(always)]
    pub fn fast_check(&self) -> bool {
        matches!(self.status(), LockState::Active)
    }

    /// 是否已完成首次推进（处于 `Active` 或 `Fused`，且结构合法）。
    ///
    /// `Unprimed` / `Tampered` / `Contended` / `Poisoned` 返回 `false`。
    #[must_use]
    #[inline(always)]
    pub fn is_primed(&self) -> bool {
        matches!(self.status(), LockState::Active | LockState::Fused)
    }

    /// 推进状态机并要求结果有效，返回校验后的布尔值（不包含崩溃处置）。
    ///
    /// 返回 `false` 时可通过 [`RuntimeLock::status`] 区分 `Fused`（熔断）与
    /// `Poisoned`（发布异常）；调用期间若有其他线程并发推进，状态可能已再次变化。
    ///
    /// # Panics
    ///
    /// 启用 `runtime-lock-std` 且内部阻塞 `Mutex` 因前序 panic 中毒时，推进锁获取会 panic。
    #[must_use]
    #[inline(always)]
    pub fn advance_checked(&self, new_token: u64) -> bool {
        cfg_match!(verify(self.advance(new_token)), {
            Ok((true, _)) => true,
            _ => false,
        })
    }

    /// 计算下一帧快照（不修改共享状态）。
    fn compute_next(&self, cur: Snapshot, ok: bool, new_token: u64) -> Snapshot {
        let candidate = if ok {
            match cur.phase {
                PHASE_UNPRIMED => Self::try_aggregate(&[new_token]),
                PHASE_ACTIVE => Self::try_aggregate(&[cur.token, new_token]),
                _ => None,
            }
        } else {
            None
        };

        let phase = if candidate.is_some() {
            PHASE_ACTIVE
        } else {
            PHASE_FUSED
        };
        let token = candidate.unwrap_or_else(|| opaque_false_fast!());

        let c1 = cur.c1.wrapping_add(1);
        let c2 = cur.c2.wrapping_add(1);
        let prev_hash = cur.hash;
        let hash = Self::hash(c1, c2, phase, token, prev_hash);
        Snapshot {
            c1,
            c2,
            phase,
            token,
            prev_hash,
            hash,
        }
    }

    /// 发布旧 `cur` 到 `rec`、新快照到 `cur`；仅短暂持有 `seq` 奇数。
    ///
    /// 任一守卫获取失败（`seq` 非偶数或 CAS 失败）都视为异常并返回 `false`；
    /// 已获取的守卫在返回/展开时由 Drop 恢复 `seq` 并置 poisoned。
    fn publish(&self, old_cur: Snapshot, next: Snapshot) -> bool {
        SeqWriteGuard::begin(&self.cur, &self.poisoned).map_or_else(
            || {
                self.poisoned.store(true, Ordering::Release);
                false
            },
            |cur_guard| {
                SeqWriteGuard::begin(&self.rec, &self.poisoned).map_or_else(
                    || false,
                    |rec_guard| {
                        // 先归档旧 cur 到 rec，再发布新 cur。
                        self.rec.write_locked(old_cur);
                        rec_guard.commit();
                        self.cur.write_locked(next);
                        cur_guard.commit();
                        true
                    },
                )
            },
        )
    }

    /// 未进入 poisoned 状态时的推进实现。
    fn advance_unpoisoned(&self, new_token: u64) -> u64 {
        let Some((cur, rec)) = self.read_stable_pair() else {
            self.poisoned.store(true, Ordering::Release);
            return opaque_false_fast!();
        };
        let ok = self.structure_ok(cur, rec);
        // Fused 为终态：直接返回合法假令牌，不写槽位、不递增计数器。
        if ok && cur.phase == PHASE_FUSED {
            return opaque_false_fast!();
        }
        let next = self.compute_next(cur, ok, new_token);
        let next_token = next.token;
        cfg_if!(self.publish(cur, next), { next_token }, {
            opaque_false_fast!()
        })
    }

    /// 推进状态机：归档当前快照至 rec，步进计数器并聚合新探针令牌。
    ///
    /// 全部不透明谓词/令牌计算在获取 `seq` 奇数之前完成；`seq` 奇数只覆盖发布
    /// 阶段的几条 store。首次推进失败（假令牌/被篡改/结构非法）直接进入 `Fused`；
    /// `Active` 阶段后将当前令牌纳入 [`token_and`]，实现单向熔断。有效 `Fused`
    /// 状态下推进为无副作用终态并返回合法假令牌，不修改槽位。返回的令牌可交给
    /// [`verify`] 校验，失败或已熔断/中毒时返回假令牌。
    ///
    /// 注意：内部 `advance_lock` 在令牌聚合与发布期间保持持有；`no_std` 下为自旋锁，
    /// 持有者被抢占时其他推进调用会忙等，线程化的 `std` 场景建议启用 `runtime-lock-std`
    /// 切换阻塞 `Mutex`。此外 `advance` 仅要求 `new_token` 是同一编译实例签发的合法
    /// 真/假令牌，不校验 nonce 新鲜度；旧真令牌重放由令牌协议层面允许，调用方需自行
    /// 保证探针令牌的新鲜性。
    ///
    /// # Panics
    ///
    /// 启用 `runtime-lock-std` 且内部阻塞 `Mutex` 因前序 panic 中毒时，推进锁获取会 panic。
    #[must_use]
    #[poly(cold = 0.0)]
    pub fn advance(&self, new_token: u64) -> u64 {
        let _advance_guard = self.advance_lock.lock();
        cfg_if!(
            self.poisoned.load(Ordering::Acquire),
            { opaque_false_fast!() },
            { self.advance_unpoisoned(new_token) }
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{opaque_false_fast, opaque_true_fast};
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn initial_state_is_unprimed_and_strict_fail_closed() {
        let lock = RuntimeLock::new(0x1234_5678_9ABC_DEF0);
        assert_eq!(lock.status(), LockState::Unprimed);
        assert!(!lock.is_primed());
        assert!(!lock.fast_check());
        assert!(!LockState::Unprimed.is_retryable());
    }

    #[test]
    fn advance_unlocks_then_fuses_permanently() {
        let lock = RuntimeLock::new(0x1111_2222_3333_4444);
        assert!(lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Active);
        assert!(lock.is_primed());
        assert!(lock.fast_check());
        assert!(!LockState::Active.is_retryable());

        // 一轮探针命中（假）后永久熔断，后续真令牌也无法恢复。
        assert!(!lock.advance_checked(opaque_false_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(lock.is_primed());
        assert!(!lock.fast_check());
        assert!(!LockState::Fused.is_retryable());
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
    }

    #[test]
    fn advance_returns_verifiable_tokens() {
        let lock = RuntimeLock::new(0x0123_4567_89AB_CDEF);
        let active = lock.advance(opaque_true_fast!());
        assert!(matches!(verify(active), Ok((true, _))));
        assert_eq!(lock.status(), LockState::Active);
        assert!(lock.fast_check());
        assert!(lock.is_primed());

        let fused = lock.advance(opaque_false_fast!());
        assert!(matches!(verify(fused), Ok((false, _))));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(!lock.fast_check());
        assert!(lock.is_primed());
    }

    #[test]
    fn first_failure_fuses_instead_of_being_erased() {
        let lock = RuntimeLock::new(0xAAAA_BBBB_CCCC_DDDD);
        // 首次推进即为假：直接 Fused，之后真令牌不可复活。
        assert!(!lock.advance_checked(opaque_false_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(lock.is_primed());
        assert!(!lock.fast_check());
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
    }

    #[test]
    fn tampered_first_token_fuses() {
        let lock = RuntimeLock::new(0x0F0F_0F0F_0F0F_0F0F);
        let tampered = opaque_true_fast!() ^ 1;
        assert!(!lock.advance_checked(tampered));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(!lock.fast_check());
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
    }

    #[test]
    fn tampered_token_after_active_fuses() {
        let lock = RuntimeLock::new(0x1F1F_2F2F_3F3F_4F4F);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let tampered = opaque_true_fast!() ^ 1;
        assert!(!lock.advance_checked(tampered));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(!lock.fast_check());
    }

    #[test]
    fn structure_tamper_is_detected() {
        let lock = RuntimeLock::new(0x5555_6666_7777_8888);
        assert!(lock.advance_checked(opaque_true_fast!()));
        assert!(lock.fast_check());
        let old_c1 = lock.cur.c1.load(Ordering::Acquire);
        lock.cur.c1.store(old_c1 + 1, Ordering::Release);
        assert_eq!(lock.status(), LockState::Tampered);
        assert!(!lock.fast_check());
        assert!(!lock.is_primed());
        assert!(!lock.advance_checked(opaque_true_fast!()));
        // 结构损坏会被持久化为 Fused/Tampered，无法恢复为有效。
        assert_eq!(lock.status(), LockState::Tampered);
    }

    #[test]
    fn phase_tamper_is_detected() {
        let lock = RuntimeLock::new(0x9999_AAAA_BBBB_CCCC);
        assert!(lock.advance_checked(opaque_true_fast!()));
        // 篡改 cur.phase 但不重算 hash -> hash 校验失败。
        lock.cur.phase.store(PHASE_UNPRIMED, Ordering::Release);
        assert_eq!(lock.status(), LockState::Tampered);
        assert!(!lock.fast_check());
    }

    #[test]
    fn odd_seq_is_contended_or_poisoned_not_deadlocked() {
        let lock = RuntimeLock::new(0x7777_8888_9999_AAAA);
        assert!(lock.advance_checked(opaque_true_fast!()));

        // 模拟异常留下的奇数 seq：advance 立即 poison 并返回失败，不会死循环。
        lock.rec.seq.store(1, Ordering::Release);
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Poisoned);
        assert!(!lock.fast_check());
        assert!(!lock.is_primed());
        // poisoned 后后续 advance 立即失败，不再触碰状态。
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Poisoned);
    }

    #[test]
    fn held_guard_reports_contended_and_abnormal_drop_poisons() {
        let lock = RuntimeLock::new(0xDEAD_BEEF_CAFE_F00D);
        assert!(lock.advance_checked(opaque_true_fast!()));

        {
            let _guard = SeqWriteGuard::begin(&lock.cur, &lock.poisoned).unwrap();
            assert_eq!(lock.cur.seq.load(Ordering::Acquire) & 1, 1);
            assert_eq!(lock.status(), LockState::Contended);
            assert!(!lock.fast_check());
            assert!(!lock.is_primed());
            // 守卫未 commit 即 Drop：恢复偶数 seq 并置 poisoned。
        }
        assert_eq!(lock.cur.seq.load(Ordering::Acquire) & 1, 0);
        assert_eq!(lock.status(), LockState::Poisoned);
        assert!(!lock.fast_check());
        assert!(!lock.is_primed());
    }

    #[test]
    fn status_and_bool_mapping_covers_all_states() {
        let mut lock = RuntimeLock::new(0x1357_9BDF_2468_ACE0);
        assert_eq!(lock.status(), LockState::Unprimed);
        assert!(!lock.fast_check());
        assert!(!lock.is_primed());

        {
            let _guard = SeqWriteGuard::begin(&lock.cur, &lock.poisoned).unwrap();
            assert_eq!(lock.status(), LockState::Contended);
            assert!(!lock.fast_check());
            assert!(!lock.is_primed());
            assert!(LockState::Contended.is_retryable());
        }
        // 上次 Drop 已 poison；用新实例验证其余状态。
        lock = RuntimeLock::new(0x1357_9BDF_2468_ACE0);
        assert!(lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Active);
        assert!(lock.fast_check());
        assert!(lock.is_primed());

        assert!(!lock.advance_checked(opaque_false_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
        assert!(!lock.fast_check());
        assert!(lock.is_primed());

        let lock = RuntimeLock::new(0x1357_9BDF_2468_ACE0);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let old_c1 = lock.cur.c1.load(Ordering::Acquire);
        lock.cur.c1.store(old_c1 + 1, Ordering::Release);
        assert_eq!(lock.status(), LockState::Tampered);
        assert!(!lock.fast_check());
        assert!(!lock.is_primed());
    }

    #[test]
    fn fused_advance_is_terminal_and_side_effect_free() {
        let lock = RuntimeLock::new(0x2468_ACE0_1357_9BDF);
        assert!(lock.advance_checked(opaque_true_fast!()));
        assert!(!lock.advance_checked(opaque_false_fast!()));
        assert_eq!(lock.status(), LockState::Fused);

        let cur_before = lock.cur.load_stable().unwrap();
        let rec_before = lock.rec.load_stable().unwrap();
        let ret = lock.advance(opaque_true_fast!());
        assert!(matches!(verify(ret), Ok((false, _))));
        assert!(!lock.advance_checked(opaque_true_fast!()));
        assert_eq!(lock.status(), LockState::Fused);
        assert_eq!(lock.cur.load_stable().unwrap(), cur_before);
        assert_eq!(lock.rec.load_stable().unwrap(), rec_before);
    }

    #[test]
    fn poison_after_snapshot_is_detected() {
        let lock = RuntimeLock::new(0xCAFE_F00D_DEAD_BEEF);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let cur = lock.cur.load_stable().unwrap();
        let rec = lock.rec.load_stable().unwrap();

        {
            let _guard = SeqWriteGuard::begin(&lock.cur, &lock.poisoned).unwrap();
            // 未提交即 Drop：置 poisoned 并恢复偶数 seq，payload 保持旧稳定值。
        }
        // 即使调用方持有 poisoned 置位前的稳定快照对，classify 的读后复检也必须拒绝。
        assert_eq!(lock.classify(Some((cur, rec))), LockState::Poisoned);
        assert_eq!(lock.status(), LockState::Poisoned);
    }

    #[test]
    fn chained_hash_detects_link_tamper() {
        let lock = RuntimeLock::new(0x0BAD_C0DE_0BAD_C0DE);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let cur = lock.cur.load_stable().unwrap();
        let bad_prev = cur.prev_hash ^ 1;
        let bad_hash = RuntimeLock::hash(cur.c1, cur.c2, cur.phase, cur.token, bad_prev);
        lock.cur.prev_hash.store(bad_prev, Ordering::Release);
        lock.cur.hash.store(bad_hash, Ordering::Release);
        assert_eq!(lock.status(), LockState::Tampered);
        assert!(!lock.fast_check());
    }

    #[test]
    fn phase_token_mismatch_is_tampered() {
        let lock = RuntimeLock::new(0x0F1E_2D3C_4B5A_6978);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let cur = lock.cur.load_stable().unwrap();
        let bad_token = opaque_false_fast!();
        let bad_hash = RuntimeLock::hash(cur.c1, cur.c2, cur.phase, bad_token, cur.prev_hash);
        lock.cur.token.store(bad_token, Ordering::Release);
        lock.cur.hash.store(bad_hash, Ordering::Release);
        assert_eq!(lock.status(), LockState::Tampered);
        assert!(!lock.fast_check());
    }

    #[test]
    fn single_snapshot_rollback_is_tampered() {
        let lock = RuntimeLock::new(0x1122_3344_5566_7788);
        assert!(lock.advance_checked(opaque_true_fast!()));
        let old_cur = lock.cur.load_stable().unwrap();
        assert!(lock.advance_checked(opaque_true_fast!()));
        // 仅回滚 cur 到上一代，rec 保持最新 -> 步进关系与 prev_hash 均不匹配。
        for (slot, key) in [
            (&lock.cur.c1, old_cur.c1),
            (&lock.cur.c2, old_cur.c2),
            (&lock.cur.phase, old_cur.phase),
            (&lock.cur.token, old_cur.token),
            (&lock.cur.prev_hash, old_cur.prev_hash),
            (&lock.cur.hash, old_cur.hash),
        ] {
            slot.store(key, Ordering::Release);
        }
        assert_eq!(lock.status(), LockState::Tampered);
    }

    #[test]
    fn concurrent_advance_and_reads_never_report_false_fuse() {
        let lock = Arc::new(RuntimeLock::new(0xDEAD_BEEF_CAFE_F00D));
        assert!(lock.advance_checked(opaque_true_fast!()));
        let mut handles = std::vec::Vec::new();
        for _ in 0..4 {
            let lock = Arc::clone(&lock);
            handles.push(thread::spawn(move || {
                for _ in 0..200 {
                    assert!(lock.advance_checked(opaque_true_fast!()));
                }
            }));
        }
        let reader = {
            let lock = Arc::clone(&lock);
            thread::spawn(move || {
                for _ in 0..2000 {
                    let status = lock.status();
                    let ok = matches!(status, LockState::Active | LockState::Contended);
                    assert!(ok, "unexpected concurrent lock status: {status:?}");
                    let _ = lock.fast_check();
                    let _ = lock.is_primed();
                }
            })
        };
        for handle in handles {
            handle.join().unwrap();
        }
        reader.join().unwrap();
        assert_eq!(lock.status(), LockState::Active);
        assert!(lock.fast_check());
        assert!(lock.is_primed());
    }
}
