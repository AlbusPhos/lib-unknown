# lib-unknown-opaque

> **Compile-time randomized opaque predicates and verification helpers for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-opaque?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-opaque)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-opaque?logo=docs.rs)](https://docs.rs/lib-unknown-opaque)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-opaque)](#开源协议-license)

---

`lib-unknown-opaque` 是 [`lib-unknown`](https://crates.io/crates/lib-unknown) 的不透明谓词子 crate，可在完整 `#![no_std]` 环境下工作（启用门面 `"opaque"` feature 时经 `lib_unknown::opaque` 导出）。

每个 `opaque_*!` 宏在编译期通过 `const_random!` 与 `poly_branch!` 随机选取一条数学恒真或恒假谓词分支，返回带校验头和滚动 nonce 掩码的 `u64` 令牌；调用方再经 `verify` 或 `verify_with` 系列函数还原布尔结果并完成抗优化分发，防止静态分析或编译器轻易将条件折叠为常量。另可经 `token_and` / `token_or` 在不短路的情况下聚合一组令牌的布尔结果，再统一还原，或经 `token_not` 在保留摘要的前提下对单个令牌取反。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-opaque = "0.9"
```

基本用法：

```rust
use lib_unknown_opaque::{opaque_true, verify_with};

fn main() {
    let mut out = 0u32;
    verify_with(
        opaque_true!(42),
        &mut out,
        |out| *out = 1,
        |out| *out = 2,
    );
    assert_eq!(out, 1);
}
```

## 核心接口与谓词层级

### 不透明谓词宏

所有谓词宏均接受可选的 `u64` 输入（如 `opaque_true!(val)`）；省略时自动使用 `const_random!()` 生成。返回的 `u64` 必须交给校验接口还原，直接比较数值本身没有意义。

| 层级 | 恒真 / 恒假宏 | 典型耗时 | 覆盖算法与适用位置 |
|:-----|:--------------|:---------|:-------------------|
| `fast` | `opaque_true_fast!` / `opaque_false_fast!` | ~10–120 ns | MBA 恒等式、斐波那契 GCD、奇平方模 8、佩尔方程；适合高频热路径与循环内部 |
| `medium` | `opaque_true_medium!` / `opaque_false_medium!` | ~60–1000 ns | 卡普雷卡尔 6174、考拉兹收敛、拉格朗日四平方和、4k+3 两平方和；适合常规业务分支 |
| `heavy` | `opaque_true_heavy!` / `opaque_false_heavy!` | ~1.2–4.5 µs | 相邻立方间质数、有界哥德巴赫分解；适合初始化、鉴权与解密入口等关键校验点 |
| `mixed` | `opaque_true!` / `opaque_false!` | 加权混合 | 默认入口，按 `fast : medium : heavy = 4 : 2 : 1` 概率随机抽取全量谓词 |

### 校验分发与工具接口

| 模块 / 导出项 | 职责说明 |
|:--------------|:---------|
| `verify(r)` | 解码并校验掩码令牌，返回 `Result<(bool, (u8, u8))>`：首项为布尔值，次项为 `mask` 输入的 16 位摘要 `(o 全字折叠高 8 位, o 原始低 8 位)`；校验头遭篡改时返回 `ErrType::DataTampered`。只关心结果时用 `.0` 取布尔值 |
| `token_and(&[u64])` / `token_or(&[u64])` | 对一组令牌归约求与 / 或并重新签发聚合令牌：逐一校验全部令牌（布尔维度不短路），摘要逐字节异或累积；空切片返回 `ErrType::EmptyInput`，任一令牌被篡改则于首个失败处返回 `ErrType::DataTampered` |
| `token_not(r)` | 对令牌执行逻辑取反并重新签发，保留原始 16 位摘要 `(fold8, low8)`；输入令牌校验失败返回 `ErrType::DataTampered` |
| `verify_with_true` / `verify_with_false` | 单分支校验分发（校验失败则进入自旋阻断，防止攻击者篡改令牌跳过判断） |
| `verify_with(r, i, tf, ff)` | 同构双分支校验分发，依据还原的布尔值调用 `tf` 或 `ff` |
| `cfg_if!` / `cfg_match!` | 基于函数指针表的抗优化运行时分发宏（支持非 `Copy` 捕获值） |
| `utils` | 确定性 Miller–Rabin `is_prime`、`isqrt`、`fib_u64`、`gcd_u32` / `gcd_u64`、`inv_mul64` 与令牌 `mask` |
| `calc` | `fast` / `medium` / `heavy` 三层底层谓词函数集合 |

聚合多个谓词令牌后再统一校验（任一为假则聚合结果为假；摘要为各输入摘要的逐字节异或）：

```rust
use lib_unknown_opaque::{mask, token_and, verify};

fn main() {
    let a = mask(42, true);
    let b = mask(7, true);
    let (value, _digest) = verify(token_and(&[a, b]).unwrap()).unwrap();
    assert!(value);
}
```

> **迁移提示**：旧版本 `verify` 返回 `Result<bool>`，现返回 `Result<(bool, (u8, u8))>`——将原有 `verify(r).unwrap()` 布尔判断改为 `verify(r).unwrap().0`；校验头由 14 位扩至 18 位，旧格式令牌不兼容，须以新格式重新签发。

### 运行时锁与单向熔断（需 `"runtime-lock"` Feature）

`runtime_lock::RuntimeLock` 提供双副本不透明令牌锁与单向熔断状态机，**只包含纯锁和熔断逻辑**，不包含探针采集、崩溃处置或任务调度（由调用方组合）：

| 接口 | 说明 |
|:-----|:-----|
| `RuntimeLock::new(seed)` / `new_random()` | 构造 `Unprimed` 状态的实例（种子会被规范化为奇数，且不是安全参数）；`new_random` 使用库内单一调用点的编译期随机种子（同一构建内的多个实例共享该种子） |
| `advance(new_token)` / `advance_checked(new_token)` | 归档当前快照、步进计数器并聚合探针令牌；`advance` 返回可交给 `verify` 校验的不透明结果令牌，`advance_checked` 直接返回校验后的布尔结果；有效 `Fused` 状态下为无副作用终态，直接返回合法假令牌且不改写槽位 |
| `status()` / `LockState` | 纯只读状态查询：`Unprimed` / `Active` / `Fused` / `Tampered` / `Contended` / `Poisoned`；仅 `Contended` 可通过 `LockState::is_retryable()` 判定为可重试瞬态竞争，其余非 `Active` 状态均为 fail-closed |
| `fast_check()` | 纯只读门禁（等价于 `status() == LockState::Active`）：仅结构合法且处于 `Active` 放行状态时返回 `true`；未 priming、瞬态竞争、写者异常中毒、熔断与篡改均返回 `false` |
| `is_primed()` | 纯只读查询：结构合法且已完成首次推进（`Active` 或 `Fused`）时为 `true`；`Unprimed` / 篡改 / 竞争 / 中毒返回 `false` |

- 生命周期 `Unprimed → Active → Fused` 存入双副本，快照 hash 通过 `prev_hash` 与上一帧链接并参与结构校验（同时校验 phase 与令牌布尔值的一致性）：初始 `Unprimed` 默认 fail-closed；**首次 `advance` 无论真假都会离开 `Unprimed`**，为真进入 `Active`，为假或被篡改直接 `Fused`，不会出现首次失败被后续真令牌复活；`Active` 后当前令牌纳入每次聚合，任一探针为假或被篡改即熔断。
- 写者只在发布阶段短暂持有奇数 `seq`，全部不透明谓词/令牌计算在写锁外完成；`SeqWriteGuard` 通过 CAS 提交，异常/panic Drop 或 CAS 失败时先置 `Poisoned` 再恢复偶数 `seq`（或保持 fail-closed），避免死循环与 seq 残留。
- 读路径是**纯只读**操作：仅执行原子读取、结构 hash 校验与 `verify`，不调用 `mask`、不触碰全局 nonce、不执行不透明谓词；内部以 `(cur, rec)` 一致快照对区分瞬态竞争、篡改、熔断与中毒，读取快照后会复检 `poisoned`，`fast_check()` 在竞争或异常期间保守返回 `false`（可稍后重试），不会把竞争误报为放行。调用方需要分流“稍后重试”与“永久终态”时应使用 `status()`（`Contended` 可重试，`Fused` / `Tampered` / `Poisoned` 为终态）。
- `new_token` 与内部令牌必须来自同一编译实例的 `lib-unknown-opaque`（同 `SEED`）；混用不同版本 crate 或不同 `SEED` 的旧版重导出会导致令牌校验失败，`advance_checked` 返回 `false` 且锁进入 `Fused`（不会恢复为 `Active`）。令牌协议不校验 nonce 新鲜度，旧真令牌重放可被接受，调用方须自行保证探针令牌新鲜且不暴露给不可信输入。
- 依赖 `AtomicU64`，启用该特性时目标平台须支持 `target_has_atomic = "64"`；`std` 下游可启用 `runtime-lock-std` 切换为阻塞 Mutex（门面 `std` 会传递 `lib-unknown-opaque?/std`，仅在启用 `runtime-lock` 时切换其 Mutex 后端，不会单独激活 `runtime-lock`）。`no_std` 下内部 `advance_lock` 为自旋锁，持有者被抢占时其他推进调用会忙等，线程化场景建议启用阻塞后端。

```rust
# #[cfg(feature = "runtime-lock")]
# fn main() {
use lib_unknown_opaque::runtime_lock::{LockState, RuntimeLock};
use lib_unknown_opaque::{opaque_false_fast, opaque_true_fast};

let lock = RuntimeLock::new(0x1234_5678_9ABC_DEF0);
assert_eq!(lock.status(), LockState::Unprimed);
assert!(!lock.is_primed());
assert!(!lock.fast_check());
assert!(lock.advance_checked(opaque_true_fast!()));
assert_eq!(lock.status(), LockState::Active);
assert!(lock.is_primed());
assert!(lock.fast_check());
assert!(!lock.advance_checked(opaque_false_fast!()));
assert_eq!(lock.status(), LockState::Fused);
assert!(lock.is_primed());
assert!(!lock.fast_check());
# }
# #[cfg(not(feature = "runtime-lock"))]
# fn main() {}
```

## 特性标志 (Feature Flags)

| Feature | 默认启用 | 说明 |
|:--------|:--------:|:-----|
| `runtime-lock` | ❌ | 启用 `runtime_lock` 模块（依赖 `lib-unknown-lock` 与 `lib-unknown-crypto/crypto-core`） |
| `std` | ❌ | 为已启用的 `lib-unknown-lock` 依赖转发 `std`（阻塞 Mutex 后端），不单独激活 `runtime-lock` |
| `runtime-lock-std` | ❌ | `runtime-lock` + `std`（在启用运行时锁时使用阻塞 Mutex） |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]` 且不依赖 `alloc` 与 `libc`。
- **架构兼容**：`cfg_if!` / `cfg_match!` 在 `x86` / `x86_64` 使用内联汇编查表，在其余目标架构自动回退到 `read_volatile` 查表。

## 安全性边界

- 不透明谓词仅用于提升逆向与静态符号执行分析成本，**不构成密码学级密钥保护**；
- `verify` 返回的第二项仅为 `mask` 输入 `o` 的 16 位有损摘要（全字折叠 + 低字节）：它会泄漏输入的低字节信息且存在大量碰撞，只适用于上述令牌聚合语境，**不得用作密码学指纹或机密数据的比较依据**；
- `verify_with*` 在检测到令牌被篡改（`ErrType::DataTampered`）时会进入 `spin_loop()` 死循环，直接面向不可信输入的容错路径请使用 `verify()` 并显式处理 `Result`；
- `RuntimeLock` 的结构 hash（含 `prev_hash` 相邻帧衔接）与令牌校验**不是密码学 MAC**：`seed` 可由 `c2 - c1` 推导，`mask` / `verify` 公开且令牌可重放（旧真令牌可再次通过 `advance`），`phase` 虽受 hash 约束但**同时恢复整对历史 `(cur, rec)` 快照仍可令 `Fused` 回到 `Active`**；`new_random` 在同一构建中的多个实例共享编译期种子；`RuntimeLock` 不能抵抗能主动读写进程内存的攻击者，仅用于提升逆向/静态分析成本、检测意外损坏与非一致性写入，以及在诚实内存且正常 API 顺序前提下实现单向熔断。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
