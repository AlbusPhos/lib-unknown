// SPDX-License-Identifier: MPL-2.0
//! 运行时状态锁与单向熔断状态机（纯锁与熔断逻辑）。
//!
//! 本模块只提供状态机与不透明令牌校验，不包含探针采集、崩溃处置或任务调度：
//! 调用方在检查点调用 [`RuntimeLock::advance`] / [`RuntimeLock::advance_checked`]
//! 注入新鲜探针令牌，通过 [`RuntimeLock::peek`] 查询状态，或用
//! [`RuntimeLock::try_is_primed`] 判断是否完成首次推进；
//! 需要检测整块内存回滚时，使用 [`RuntimeLock::checkpoint`] 在可信位置保存带外锚点，
//! 之后通过 [`RuntimeLock::check_anchor`] 校验。
//!
//! 写者由自旋互斥标志串行化，发布阶段以单个 `seq` 保护双帧（`cur` / `rec`）；
//! 读路径不调用 `mask`、不执行不透明谓词，但检测到结构篡改或锚点回滚时会永久进入
//! `Poisoned`（首次触发篡改的查询返回 `Tampered`）。

use crate::{cfg_if, cfg_match, opaque_false_fast, token_and, verify};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use lib_unknown_crypto::core::mix2612183::mix64_2612183;
use lib_unknown_polymorphism::poly;

/// 读取 seqlock 时的有界重试次数。
const READ_RETRIES: usize = 128;

/// 生命周期阶段（写入帧并参与 hash / token 校验）。
const PHASE_UNPRIMED: u64 = 0;
const PHASE_ACTIVE: u64 = 1;
const PHASE_FUSED: u64 = 2;

/// 创世帧（step 0）的 prev_hash 占位值。
const GENESIS_HASH: u64 = 0;

// 域分离常量。
const DOMAIN_SEED: u64 = 0x1656_67B1_9E37_79F9;
const DOMAIN_PAD: u64 = 0x5A17_0C3B_9E21_4D87;
const DOMAIN_HASH: u64 = 0xC2B2_AE3D_27D4_EB4F;
const ABSORB_K: u64 = 0x9E37_79B9_7F4A_7C15;
const ABSORB_C: u64 = 0xD6E8_FEB8_6659_FD93;

/// 运行时锁的状态快照。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
#[non_exhaustive]
pub enum LockState {
    /// 双帧结构合法，但尚未完成首次推进（未 priming，fail-closed）。
    Unprimed,
    /// 双帧结构合法且处于放行状态。
    Active,
    /// 已进入单向熔断状态（终态，不可恢复为 `Active`）。
    Fused,
    /// 结构不变量、hash 链、令牌或 phase-token 一致性校验失败（检测到即永久 Poisoned）。
    Tampered,
    /// 读取在有界重试内未得到一致视图，且存在合法写者（瞬态，可稍后重试）。
    Contended,
    /// 实例已永久失效（写者异常、seq 损坏、检测到篡改或回滚）。
    Poisoned,
}

impl LockState {
    /// 是否属于可稍后重试的瞬态状态（仅 [`LockState::Contended`]）。
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Contended)
    }
}

/// 调用方持有的带外锚点（推进步数与帧 hash）。
///
/// 用于检测整块内存回滚或分叉：调用方在可信位置保存锚点，
/// 之后通过 [`RuntimeLock::check_anchor`] 校验内存中的状态是否“不早于”锚点。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
pub struct Anchor {
    step: u64,
    hash: u64,
}

impl Anchor {
    /// 锚点对应的推进步数（创世帧为 0）。
    #[inline]
    pub const fn step(&self) -> u64 {
        self.step
    }

    #[inline]
    fn of(seed: u64, cur: &Frame) -> Self {
        Self {
            step: cur.c1.wrapping_sub(seed),
            hash: cur.hash,
        }
    }
}

// ---------------------------------------------------------------------------
// 混合与派生函数
// ---------------------------------------------------------------------------

/// 逐字吸收：`state` 与 `word` 混合为新状态。
#[inline]
fn absorb(state: u64, word: u64) -> u64 {
    mix64_2612183(state.rotate_left(23) ^ word.wrapping_mul(ABSORB_K) ^ ABSORB_C)
}

/// seed 的混淆掩码。
#[inline]
fn seed_pad() -> u64 {
    mix64_2612183(DOMAIN_SEED)
}

/// 令牌加盲掩码：绑定 seed、帧序号、阶段与前一帧 hash。
/// 将某帧的密文令牌复制到其他帧或其他实例时，解盲结果将不再有效。
#[inline]
fn token_pad(seed: u64, c1: u64, phase: u64, prev_hash: u64) -> u64 {
    let s = absorb(DOMAIN_PAD, seed);
    let s = absorb(s, c1);
    let s = absorb(s, phase);
    absorb(s, prev_hash)
}

/// 帧摘要：覆盖 seed 与帧内全部字段（包括加盲后的令牌）。
#[inline]
fn frame_digest(seed: u64, c1: u64, c2: u64, phase: u64, sealed: u64, prev_hash: u64) -> u64 {
    let s = absorb(DOMAIN_HASH, seed);
    let s = absorb(s, c1);
    let s = absorb(s, c2);
    let s = absorb(s, phase);
    let s = absorb(s, sealed);
    absorb(s, prev_hash)
}

// ---------------------------------------------------------------------------
// 帧与存储布局
// ---------------------------------------------------------------------------

/// 单个帧的逻辑视图。`sealed` 为加盲后的令牌，明文令牌通过 [`Frame::raw_token`] 恢复。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Frame {
    c1: u64,
    c2: u64,
    phase: u64,
    sealed: u64,
    prev_hash: u64,
    hash: u64,
}

impl Frame {
    /// 由明文令牌构造帧：加盲存放，并计算摘要。
    fn seal(seed: u64, c1: u64, c2: u64, phase: u64, raw_token: u64, prev_hash: u64) -> Self {
        let sealed = raw_token ^ token_pad(seed, c1, phase, prev_hash);
        let hash = frame_digest(seed, c1, c2, phase, sealed, prev_hash);
        Self {
            c1,
            c2,
            phase,
            sealed,
            prev_hash,
            hash,
        }
    }

    /// 解盲得到明文令牌（仅在校验与聚合时使用）。
    #[inline]
    fn raw_token(&self, seed: u64) -> u64 {
        self.sealed ^ token_pad(seed, self.c1, self.phase, self.prev_hash)
    }

    #[inline]
    fn digest_ok(&self, seed: u64) -> bool {
        self.hash
            == frame_digest(
                seed,
                self.c1,
                self.c2,
                self.phase,
                self.sealed,
                self.prev_hash,
            )
    }
}

/// 缓存行隔离，避免读多写少字段之间的伪共享。
#[repr(align(64))]
struct CachePadded<T>(T);

/// 单帧的原子存储。
struct RawFrame {
    c1: AtomicU64,
    c2: AtomicU64,
    phase: AtomicU64,
    sealed: AtomicU64,
    prev_hash: AtomicU64,
    hash: AtomicU64,
}

impl RawFrame {
    fn new(f: Frame) -> Self {
        Self {
            c1: AtomicU64::new(f.c1),
            c2: AtomicU64::new(f.c2),
            phase: AtomicU64::new(f.phase),
            sealed: AtomicU64::new(f.sealed),
            prev_hash: AtomicU64::new(f.prev_hash),
            hash: AtomicU64::new(f.hash),
        }
    }

    /// 负载读取使用 `Relaxed`，由外层 seqlock 的 fence 保证顺序。
    #[inline]
    fn load_relaxed(&self) -> Frame {
        Frame {
            c1: self.c1.load(Ordering::Relaxed),
            c2: self.c2.load(Ordering::Relaxed),
            phase: self.phase.load(Ordering::Relaxed),
            sealed: self.sealed.load(Ordering::Relaxed),
            prev_hash: self.prev_hash.load(Ordering::Relaxed),
            hash: self.hash.load(Ordering::Relaxed),
        }
    }

    /// 仅允许在持有奇数 seq 的写窗口内调用。
    #[inline]
    fn store_relaxed(&self, f: &Frame) {
        self.c1.store(f.c1, Ordering::Relaxed);
        self.c2.store(f.c2, Ordering::Relaxed);
        self.phase.store(f.phase, Ordering::Relaxed);
        self.sealed.store(f.sealed, Ordering::Relaxed);
        self.prev_hash.store(f.prev_hash, Ordering::Relaxed);
        self.hash.store(f.hash, Ordering::Relaxed);
    }
}

/// 单一 seqlock 保护的双帧：`rec` 为上一帧，`cur` 为当前帧。
struct Pair {
    seq: AtomicU64,
    cur: RawFrame,
    rec: RawFrame,
}

impl Pair {
    fn new(cur: Frame, rec: Frame) -> Self {
        Self {
            seq: AtomicU64::new(0),
            cur: RawFrame::new(cur),
            rec: RawFrame::new(rec),
        }
    }

    /// 单次 seqlock 读取（Boehm 风格）：
    /// 读 seq(Acquire) → 读负载(Relaxed) → fence(Acquire) → 复读 seq。
    fn try_read(&self) -> Option<(Frame, Frame)> {
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 & 1 != 0 {
            return None;
        }
        let cur = self.cur.load_relaxed();
        let rec = self.rec.load_relaxed();
        fence(Ordering::Acquire);
        let s2 = self.seq.load(Ordering::Acquire);
        if s1 == s2 { Some((cur, rec)) } else { None }
    }

    fn read_bounded(&self) -> Option<(Frame, Frame)> {
        for _ in 0..READ_RETRIES {
            if let Some(pair) = self.try_read() {
                return Some(pair);
            }
            core::hint::spin_loop();
        }
        None
    }
}

// ---------------------------------------------------------------------------
// 写者侧 RAII 守卫
// ---------------------------------------------------------------------------

/// 写者互斥守卫（自旋锁）。Drop 时必定释放，保证 unwind 安全。
struct WriterLock<'a> {
    flag: &'a AtomicBool,
}

impl<'a> WriterLock<'a> {
    #[inline]
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self { flag })
    }

    #[inline]
    fn acquire(flag: &'a AtomicBool) -> Self {
        loop {
            if let Some(guard) = Self::try_acquire(flag) {
                return guard;
            }
            core::hint::spin_loop();
        }
    }
}

impl Drop for WriterLock<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// seq 奇数写窗口的守卫。
///
/// 未提交即被 Drop（写者 panic 或提前退出）时：先置 `poisoned`，再把 seq 恢复为偶数。
/// 顺序保证：读者若观察到恢复后的偶数 seq，随后必然能观察到 `poisoned == true`。
struct SeqWrite<'a> {
    pair: &'a Pair,
    base: u64,
    poisoned: &'a AtomicBool,
    committed: bool,
}

impl<'a> SeqWrite<'a> {
    /// 调用方必须已持有 `writer`。seq 若已为奇数，说明状态被破坏，返回 `None`。
    fn begin(pair: &'a Pair, poisoned: &'a AtomicBool) -> Option<Self> {
        let base = pair.seq.load(Ordering::Relaxed);
        if base & 1 != 0 {
            return None;
        }
        pair.seq.store(base.wrapping_add(1), Ordering::Relaxed);
        // StoreStore：odd seq 必须先于负载写入对读者可见。
        fence(Ordering::Release);
        Some(Self {
            pair,
            base,
            poisoned,
            committed: false,
        })
    }

    /// 原子地完成一次双帧发布：`rec ← new_rec`，`cur ← new_cur`。
    fn write(&self, new_rec: &Frame, new_cur: &Frame) {
        self.pair.rec.store_relaxed(new_rec);
        self.pair.cur.store_relaxed(new_cur);
    }

    fn commit(mut self) {
        self.pair
            .seq
            .store(self.base.wrapping_add(2), Ordering::Release);
        self.committed = true;
    }
}

impl Drop for SeqWrite<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.poisoned.store(true, Ordering::Release);
            self.pair
                .seq
                .store(self.base.wrapping_add(2), Ordering::Release);
        }
    }
}

/// 推进期间若发生 unwind，自动置位 `poisoned`（fail-closed）。
struct PoisonOnUnwind<'a> {
    poisoned: &'a AtomicBool,
    armed: bool,
}

impl<'a> PoisonOnUnwind<'a> {
    #[inline]
    fn arm(poisoned: &'a AtomicBool) -> Self {
        Self {
            poisoned,
            armed: true,
        }
    }

    #[inline]
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PoisonOnUnwind<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.poisoned.store(true, Ordering::Release);
        }
    }
}

// ---------------------------------------------------------------------------
// 校验逻辑
// ---------------------------------------------------------------------------

/// 令牌的布尔值须与阶段一致。
#[inline]
fn token_for_phase_ok(phase: u64, raw: u64) -> bool {
    let expected = match phase {
        PHASE_ACTIVE => true,
        PHASE_UNPRIMED | PHASE_FUSED => false,
        _ => return false,
    };
    matches!(verify(raw), Ok((is_true, _)) if is_true == expected)
}

/// 阶段转移约束（由 step = cur.c1 - seed 决定）：
///
/// - step 1：初始帧，cur 与 rec 均为 UNPRIMED，rec 为创世帧（prev_hash = GENESIS）；
/// - step 2：rec 为初始帧（UNPRIMED），cur 为 ACTIVE 或 FUSED；
/// - step ≥ 3：rec 必为 ACTIVE（FUSED 为终态，永不被归档），cur 为 ACTIVE 或 FUSED。
#[inline]
fn phase_chain_ok(step: u64, cur: &Frame, rec: &Frame) -> bool {
    let cur_live = cur.phase == PHASE_ACTIVE || cur.phase == PHASE_FUSED;
    match step {
        1 => {
            cur.phase == PHASE_UNPRIMED
                && rec.phase == PHASE_UNPRIMED
                && rec.prev_hash == GENESIS_HASH
        }
        2 => rec.phase == PHASE_UNPRIMED && cur_live,
        _ => rec.phase == PHASE_ACTIVE && cur_live,
    }
}

// ---------------------------------------------------------------------------
// 公共 API
// ---------------------------------------------------------------------------

/// 双帧不透明令牌锁与单向熔断器。
///
/// 实例不依赖全局状态；`seed` 在 `new` 中强制为奇数。
pub struct RuntimeLock {
    pair: CachePadded<Pair>,
    writer: CachePadded<AtomicBool>,
    poisoned: CachePadded<AtomicBool>,
    seed_enc: u64,
}

impl RuntimeLock {
    /// 使用给定种子构造处于 `Unprimed` 状态的锁。
    ///
    /// 种子会被规范化为奇数，且不作为安全参数（仅用于避免不同实例共享同一状态布局）。
    #[poly]
    pub fn new(seed: u64) -> Self {
        let seed = seed | 1;

        // step 0：创世帧（rec）。
        let rec = Frame::seal(
            seed,
            seed,
            seed.wrapping_add(seed),
            PHASE_UNPRIMED,
            opaque_false_fast!(),
            GENESIS_HASH,
        );
        // step 1：初始 cur，领先 rec 一步。
        let cur = Frame::seal(
            seed,
            seed.wrapping_add(1),
            seed.wrapping_add(seed).wrapping_add(1),
            PHASE_UNPRIMED,
            opaque_false_fast!(),
            rec.hash,
        );

        Self {
            pair: CachePadded(Pair::new(cur, rec)),
            writer: CachePadded(AtomicBool::new(false)),
            poisoned: CachePadded(AtomicBool::new(false)),
            seed_enc: seed ^ seed_pad(),
        }
    }

    #[inline]
    fn seed(&self) -> u64 {
        self.seed_enc ^ seed_pad()
    }

    #[inline]
    fn is_poisoned(&self) -> bool {
        self.poisoned.0.load(Ordering::Acquire)
    }

    #[inline]
    fn poison(&self) {
        self.poisoned.0.store(true, Ordering::Release);
    }

    /// 完整结构校验（纯函数，只读）。
    fn structure_ok(seed: u64, cur: &Frame, rec: &Frame) -> bool {
        let step = cur.c1.wrapping_sub(seed);
        if step == 0 {
            return false;
        }
        if cur.c2.wrapping_sub(cur.c1) != seed || rec.c2.wrapping_sub(rec.c1) != seed {
            return false;
        }
        if cur.c1 != rec.c1.wrapping_add(1) || cur.c2 != rec.c2.wrapping_add(1) {
            return false;
        }
        if cur.prev_hash != rec.hash {
            return false;
        }
        if rec.phase == PHASE_FUSED {
            return false;
        }
        if !phase_chain_ok(step, cur, rec) {
            return false;
        }
        if !cur.digest_ok(seed) || !rec.digest_ok(seed) {
            return false;
        }
        token_for_phase_ok(cur.phase, cur.raw_token(seed))
            && token_for_phase_ok(rec.phase, rec.raw_token(seed))
    }

    /// 对一组令牌做聚合，并要求结果为真（仅写路径使用）。
    #[poly(cold = 0.0)]
    fn try_aggregate(tokens: &[u64]) -> Option<u64> {
        token_and(tokens).ok().and_then(|tok| {
            verify(tok)
                .ok()
                .filter(|(is_true, _)| *is_true)
                .map(|_| tok)
        })
    }

    /// 计算后继帧（调用方须保证 `cur` 结构合法且非 FUSED）。
    fn successor(seed: u64, cur: &Frame, new_token: u64) -> Frame {
        let candidate = match cur.phase {
            PHASE_UNPRIMED => Self::try_aggregate(&[new_token]),
            PHASE_ACTIVE => Self::try_aggregate(&[cur.raw_token(seed), new_token]),
            _ => None,
        };
        let c1 = cur.c1.wrapping_add(1);
        let c2 = cur.c2.wrapping_add(1);
        match candidate {
            Some(tok) => Frame::seal(seed, c1, c2, PHASE_ACTIVE, tok, cur.hash),
            None => Frame::seal(seed, c1, c2, PHASE_FUSED, opaque_false_fast!(), cur.hash),
        }
    }

    /// 由已持有 `writer` 的调用方调用：归档旧 cur 到 rec，发布 next 为新 cur。
    fn publish(&self, old_cur: &Frame, next: &Frame) -> bool {
        let Some(txn) = SeqWrite::begin(&self.pair.0, &self.poisoned.0) else {
            self.poison();
            return false;
        };
        txn.write(old_cur, next);
        txn.commit();
        true
    }

    /// 在双帧一致视图上求值；结构异常即永久熔断。
    fn evaluate(&self, cur: Frame, rec: Frame) -> (LockState, Option<Frame>) {
        // 先检查 poisoned：写者 Drop 中先置 poisoned 再恢复 seq，读者观察到恢复后的 seq 时
        // 必然可见此标志，从而避免把半写入的负载误判为 Tampered。
        if self.is_poisoned() {
            return (LockState::Poisoned, None);
        }
        let seed = self.seed();
        if !Self::structure_ok(seed, &cur, &rec) {
            self.poison();
            return (LockState::Tampered, None);
        }
        let state = match cur.phase {
            PHASE_UNPRIMED => LockState::Unprimed,
            PHASE_ACTIVE => LockState::Active,
            _ => LockState::Fused,
        };
        (state, Some(cur))
    }

    /// 观测：返回状态，以及结构合法时的当前帧。
    ///
    /// 除检测到篡改/损坏并永久 poison 外不修改共享状态。
    /// 有界读取失败时，尝试非阻塞获取写者标志：
    /// - 获取失败：确有合法写者在工作，返回 `Contended`；
    /// - 获取成功：无合法写者，此时 seq 仍不可读即为损坏，立即 `Poisoned`。
    fn observe(&self) -> (LockState, Option<Frame>) {
        if self.is_poisoned() {
            return (LockState::Poisoned, None);
        }
        let (cur, rec) = match self.pair.0.read_bounded() {
            Some(pair) => pair,
            None => {
                let Some(_writer) = WriterLock::try_acquire(&self.writer.0) else {
                    return (LockState::Contended, None);
                };
                match self.pair.0.try_read() {
                    Some(pair) => pair,
                    None => {
                        self.poison();
                        return (LockState::Poisoned, None);
                    }
                }
            }
        };
        self.evaluate(cur, rec)
    }

    /// 查询当前状态（只读，但检测到篡改时会永久熔断）。
    pub fn peek(&self) -> LockState {
        self.observe().0
    }

    /// 精确查询是否已完成首次推进。瞬态与故障状态通过 `Err` 原样暴露，不被折叠。
    ///
    /// # Errors
    ///
    /// 当状态为 `Contended`、`Tampered` 或 `Poisoned` 时返回 `Err(state)`。
    pub fn try_is_primed(&self) -> Result<bool, LockState> {
        match self.peek() {
            LockState::Active | LockState::Fused => Ok(true),
            LockState::Unprimed => Ok(false),
            other => Err(other),
        }
    }

    /// 推进状态机，返回本次推进后帧的解盲令牌。
    ///
    /// - 结构异常：永久熔断并返回假令牌，不覆写现场；
    /// - `Fused` 为终态：返回假令牌，不写入、不递增计数；
    /// - 其余情况：归档旧帧到 rec，发布新帧到 cur。
    #[must_use]
    #[poly(cold = 0.0)]
    pub fn advance(&self, new_token: u64) -> u64 {
        if self.is_poisoned() {
            return opaque_false_fast!();
        }
        let guard = PoisonOnUnwind::arm(&self.poisoned.0);
        let out = self.advance_locked(new_token);
        guard.disarm();
        out
    }

    fn advance_locked(&self, new_token: u64) -> u64 {
        let _writer = WriterLock::acquire(&self.writer.0);

        if self.is_poisoned() {
            return opaque_false_fast!();
        }
        // 持有写者标志时不应存在合法写者：读取失败即为损坏。
        let Some((cur, rec)) = self.pair.0.try_read() else {
            self.poison();
            return opaque_false_fast!();
        };
        let seed = self.seed();
        if !Self::structure_ok(seed, &cur, &rec) {
            self.poison();
            return opaque_false_fast!();
        }
        if cur.phase == PHASE_FUSED {
            return opaque_false_fast!();
        }

        let next = Self::successor(seed, &cur, new_token);
        let out = next.raw_token(seed);
        cfg_if!(self.publish(&cur, &next), { out }, { opaque_false_fast!() })
    }

    /// 推进并要求结果为有效的真令牌。
    #[must_use]
    #[inline(always)]
    pub fn advance_checked(&self, new_token: u64) -> bool {
        cfg_match!(verify(self.advance(new_token)), {
            Ok((true, _)) => true,
            _ => false,
        })
    }

    /// 取得当前稳定状态的锚点，供调用方在可信位置保存。
    ///
    /// # Errors
    ///
    /// 当状态为 `Contended`、`Tampered` 或 `Poisoned` 时返回 `Err(state)`。
    pub fn checkpoint(&self) -> Result<Anchor, LockState> {
        match self.observe() {
            (LockState::Unprimed | LockState::Active | LockState::Fused, Some(cur)) => {
                Ok(Anchor::of(self.seed(), &cur))
            }
            (state, _) => Err(state),
        }
    }

    /// 以外部锚点检测回滚与分叉：
    /// - 当前步数小于锚点步数 → 回滚；
    /// - 步数相同但 hash 不同 → 分叉。
    ///
    /// 两种情况均永久熔断并返回 `Tampered`。
    pub fn check_anchor(&self, last: Anchor) -> LockState {
        let (state, cur) = self.observe();
        let Some(cur) = cur else {
            return state;
        };
        let now = Anchor::of(self.seed(), &cur);
        if now.step < last.step || (now.step == last.step && now.hash != last.hash) {
            self.poison();
            return LockState::Tampered;
        }
        state
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn false_token() -> u64 {
        opaque_false_fast!()
    }

    fn true_token() -> u64 {
        crate::opaque_true_fast!()
    }

    #[test]
    fn fresh_lock_is_unprimed() {
        let lock = RuntimeLock::new(0x1234_5678);
        assert_eq!(lock.peek(), LockState::Unprimed);
        assert_eq!(lock.try_is_primed(), Ok(false));
    }

    #[test]
    fn false_probe_fuses_and_is_terminal() {
        let lock = RuntimeLock::new(42);
        let out = lock.advance(false_token());
        assert!(matches!(verify(out), Ok((false, _))));
        assert_eq!(lock.peek(), LockState::Fused);

        let _ = lock.advance(false_token());
        assert_eq!(lock.peek(), LockState::Fused);
        assert_eq!(lock.checkpoint().map(|a| a.step()), Ok(2));
    }

    #[test]
    fn tampering_is_detected_and_sticky() {
        let lock = RuntimeLock::new(7);
        lock.pair.0.cur.c1.fetch_add(1, Ordering::Relaxed);
        assert_eq!(lock.peek(), LockState::Tampered);
        assert_eq!(lock.peek(), LockState::Poisoned);

        let _ = lock.advance(false_token());
        assert_eq!(lock.peek(), LockState::Poisoned);
    }

    #[test]
    fn stuck_odd_seq_without_writer_poisons() {
        let lock = RuntimeLock::new(9);
        lock.pair.0.seq.store(1, Ordering::Relaxed);
        assert_eq!(lock.peek(), LockState::Poisoned);
    }

    #[test]
    fn odd_seq_with_active_writer_is_contended() {
        let lock = RuntimeLock::new(9);
        lock.pair.0.seq.store(1, Ordering::Relaxed);
        lock.writer.0.store(true, Ordering::Relaxed);
        let state = lock.peek();
        assert_eq!(state, LockState::Contended);
        assert!(state.is_retryable());
        assert!(!lock.is_poisoned());
    }

    #[test]
    fn anchor_detects_rollback() {
        let lock = RuntimeLock::new(11);
        let _ = lock.advance(false_token());
        let anchor = lock.checkpoint().unwrap();
        assert_eq!(lock.check_anchor(anchor), LockState::Fused);

        let future = Anchor {
            step: anchor.step() + 1,
            hash: 0,
        };
        assert_eq!(lock.check_anchor(future), LockState::Tampered);
        assert_eq!(lock.peek(), LockState::Poisoned);
    }

    #[test]
    fn fused_is_terminal_without_side_effects() {
        let lock = RuntimeLock::new(0x2468);
        assert!(lock.advance_checked(true_token()));
        assert!(!lock.advance_checked(false_token()));
        assert_eq!(lock.peek(), LockState::Fused);

        let cur_before = lock.pair.0.cur.load_relaxed();
        let rec_before = lock.pair.0.rec.load_relaxed();
        let step_before = lock.checkpoint().unwrap().step();
        assert!(!lock.advance_checked(true_token()));
        assert_eq!(lock.peek(), LockState::Fused);
        assert_eq!(lock.pair.0.cur.load_relaxed(), cur_before);
        assert_eq!(lock.pair.0.rec.load_relaxed(), rec_before);
        assert_eq!(lock.checkpoint().unwrap().step(), step_before);
    }

    #[test]
    fn phase_token_mismatch_is_tampered() {
        let lock = RuntimeLock::new(0x9999_AAAA);
        assert!(lock.advance_checked(true_token()));
        let seed = lock.seed();
        let cur = lock.pair.0.cur.load_relaxed();
        let forged = Frame::seal(
            seed,
            cur.c1,
            cur.c2,
            PHASE_ACTIVE,
            false_token(),
            cur.prev_hash,
        );
        lock.pair.0.cur.store_relaxed(&forged);
        assert_eq!(lock.peek(), LockState::Tampered);
        assert_eq!(lock.peek(), LockState::Poisoned);
    }

    #[test]
    fn uncommitted_seq_write_poisons() {
        let lock = RuntimeLock::new(0xDEAD_BEEF);
        assert!(lock.advance_checked(true_token()));
        {
            let _txn = SeqWrite::begin(&lock.pair.0, &lock.poisoned.0).unwrap();
        }
        assert_eq!(lock.pair.0.seq.load(Ordering::Acquire) & 1, 0);
        assert_eq!(lock.peek(), LockState::Poisoned);
        assert_eq!(lock.try_is_primed(), Err(LockState::Poisoned));
        assert!(!lock.advance_checked(true_token()));
    }

    #[test]
    fn unwind_guard_poisons_only_when_armed() {
        let lock = RuntimeLock::new(13);
        {
            let _guard = PoisonOnUnwind::arm(&lock.poisoned.0);
        }
        assert_eq!(lock.peek(), LockState::Poisoned);

        let lock = RuntimeLock::new(17);
        let guard = PoisonOnUnwind::arm(&lock.poisoned.0);
        guard.disarm();
        assert_eq!(lock.peek(), LockState::Unprimed);
    }

    #[test]
    fn anchor_detects_restored_old_frames() {
        let lock = RuntimeLock::new(0x2222_3333);
        assert!(lock.advance_checked(true_token()));
        let old_cur = lock.pair.0.cur.load_relaxed();
        let old_rec = lock.pair.0.rec.load_relaxed();
        assert!(lock.advance_checked(true_token()));

        let anchor = lock.checkpoint().unwrap();
        assert_eq!(anchor.step(), 3);
        assert_eq!(lock.check_anchor(anchor), LockState::Active);

        // 模拟同时恢复整对历史 (cur, rec) 帧。
        lock.pair.0.rec.store_relaxed(&old_rec);
        lock.pair.0.cur.store_relaxed(&old_cur);
        assert_eq!(lock.check_anchor(anchor), LockState::Tampered);
        assert_eq!(lock.peek(), LockState::Poisoned);
    }


}
