//! 内存快照基线探针。
//!
//! 首次调用记录自身可执行映像中可读且非可写（`r-x` / `r--`）映射的字节作为
//! 基线；后续调用重新读取这些区间并逐字节比较，用于检测运行期 inline patch。
//! 基线状态保存在 `lib_unknown_lock::Mutex` 中，并发获取失败时返回 `None`。
//!
//! 同时提供可配置的分块快照 API `ChunkedSnapshot`：按固定块大小（默认
//! 256 KiB）切分基线，每 tick 轮转检查若干块（默认 4 块）并额外检查 1 个
//! 随机块，适合大段代码或周期性检查场景。

#![allow(dead_code)]

use alloc::vec::Vec;

use lib_unknown_polymorphism::poly;

/// 分块快照的默认块大小（256 KiB）。
pub(crate) const CHUNK_SIZE: usize = 256 * 1024;

/// 分块快照每 tick 默认轮转检查的块数。
pub(crate) const ROTATE_PER_TICK: usize = 4;

/// 默认全量快照允许的最大受监控字节数（4 MiB）。
const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// 基线中的一个连续内存段及其内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SegmentBaseline {
    /// 段起始虚拟地址。
    pub(crate) start: usize,
    /// 建立基线时读取到的段内容。
    pub(crate) bytes: Vec<u8>,
}

/// 分块快照中的单个块基线。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotChunk {
    /// 块起始虚拟地址。
    pub(crate) addr: usize,
    /// 建立基线时读取到的块内容。
    pub(crate) bytes: Vec<u8>,
}

/// 可配置分块大小与轮转策略的快照状态。
///
/// 构造时按 `chunk_size` 把一段基线字节切分为若干 [`SnapshotChunk`]；之后
/// 每个 tick 通过 [`ChunkedSnapshot::tick_indices`] 取得本轮要检查的块下标：
/// 从 `cursor` 开始轮转 `rotate_per_tick` 个不同块，再追加一个由调用方提供的
/// 随机块下标（可能与前轮转块重复）。轮转游标随 tick 前进。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChunkedSnapshot {
    /// 所有分块基线。
    pub(crate) chunks: Vec<SnapshotChunk>,
    /// 配置的块大小（字节，非零）。
    pub(crate) chunk_size: usize,
    /// 每 tick 轮转检查的块数（非零；块数不足时取全部）。
    pub(crate) rotate_per_tick: usize,
    /// 下一个轮转块下标。
    pub(crate) cursor: usize,
}

impl ChunkedSnapshot {
    /// 从一段连续基线字节构造分块快照。
    ///
    /// `chunk_size` 或 `rotate_per_tick` 为 0、`bytes` 为空或地址溢出时返回
    /// `None`。
    #[poly]
    pub(crate) fn from_segment(
        base: usize,
        bytes: &[u8],
        chunk_size: usize,
        rotate_per_tick: usize,
    ) -> Option<Self> {
        if chunk_size == 0 || rotate_per_tick == 0 || bytes.is_empty() {
            return None;
        }
        let mut chunks = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = offset.saturating_add(chunk_size).min(bytes.len());
            let addr = base.checked_add(offset)?;
            chunks.push(SnapshotChunk {
                addr,
                bytes: bytes[offset..end].to_vec(),
            });
            offset = end;
        }
        Some(Self {
            chunks,
            chunk_size,
            rotate_per_tick,
            cursor: 0,
        })
    }

    /// 取得下一轮要检查的块下标并推进轮转游标。
    ///
    /// 从当前 `cursor` 起轮转 `min(rotate_per_tick, chunks.len())` 个块（不重复），
    /// 随后追加 `random_pick % chunks.len()` 对应的随机块（可能与轮转块重复）。
    /// 空快照返回空列表。`random_pick` 由调用方提供以便测试确定性。
    #[poly]
    pub(crate) fn tick_indices(&mut self, random_pick: usize) -> Vec<usize> {
        let len = self.chunks.len();
        if len == 0 {
            return Vec::new();
        }
        let take = self.rotate_per_tick.min(len);
        let mut indices = Vec::with_capacity(take + 1);
        for _ in 0..take {
            indices.push(self.cursor % len);
            self.cursor = (self.cursor + 1) % len;
        }
        indices.push(random_pick % len);
        indices
    }
}

/// 比较两块字节是否完全相同（纯函数）。
#[poly]
pub(crate) fn chunk_matches(baseline: &[u8], current: &[u8]) -> bool {
    baseline == current
}

/// 按 `chunk_size` 分块比较两份合成数据是否一致（纯函数）。
///
/// `chunk_size` 为 0 或长度不同返回 `false`；空切片视为一致。
#[poly]
pub(crate) fn chunked_bytes_match(baseline: &[u8], current: &[u8], chunk_size: usize) -> bool {
    if chunk_size == 0 || baseline.len() != current.len() {
        return false;
    }
    let mut offset = 0usize;
    while offset < baseline.len() {
        let end = offset.saturating_add(chunk_size).min(baseline.len());
        if !chunk_matches(&baseline[offset..end], &current[offset..end]) {
            return false;
        }
        offset = end;
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::{ChunkedSnapshot, SegmentBaseline, chunk_matches};
    use alloc::vec::Vec;

    use lib_unknown_lock::Mutex;
    use lib_unknown_polymorphism::poly;

    use crate::detect::hook::linux::smaps::{
        MapEntry, current_exe_path, read_process_memory, read_self_maps,
    };

    /// 默认快照跟踪的最大字节数（4 MiB）。
    const MAX_BASELINE_BYTES: usize = super::MAX_SNAPSHOT_BYTES;
    /// 单次读取比较的块大小。
    const COMPARE_CHUNK: usize = 4096;

    /// 首次调用捕获的自身可执行映像基线。
    struct SnapshotBaseline {
        segments: Vec<SegmentBaseline>,
    }

    /// 全局快照基线状态；`None` 表示尚未成功建立基线。
    static SNAPSHOT: Mutex<Option<SnapshotBaseline>> = Mutex::new(None);

    /// 把布尔判定结果编码为不透明谓词令牌。
    #[poly]
    fn encode_pass(pass: bool) -> u64 {
        let mut ret = lib_unknown_opaque::opaque_true!();
        crate::merge_token(&mut ret, crate::step_token(pass));
        ret
    }

    /// 首次调用：捕获自身可执行文件可读且非可写的映射内容。
    ///
    /// 通过 `/proc/self/maps` 仅选取路径等于 `/proc/self/exe` 链接目标的
    /// `r-x` / `r--` 映射（排除 vdso、匿名映射与 JIT）；总字节数超过 4 MiB、
    /// 映射不可读、读取失败或没有匹配映射时返回 `None`。
    #[poly]
    fn capture_baseline() -> Option<SnapshotBaseline> {
        let exe = current_exe_path()?;
        let maps = read_self_maps()?;
        let mut segments = Vec::new();
        let mut total = 0usize;

        for region in &maps {
            if !region.perms.read || region.perms.write {
                continue;
            }
            if region.path.as_deref() != Some(exe.as_slice()) {
                continue;
            }
            let len = region.end.checked_sub(region.start)?;
            if len == 0 {
                continue;
            }
            total = total.checked_add(len)?;
            if total > MAX_BASELINE_BYTES {
                return None;
            }
            let mut bytes = alloc::vec![0u8; len];
            read_process_memory(region.start, &mut bytes, &maps)?;
            segments.push(SegmentBaseline {
                start: region.start,
                bytes,
            });
        }

        if segments.is_empty() {
            None
        } else {
            Some(SnapshotBaseline { segments })
        }
    }

    /// 后续调用：重新读取每个基线段并比较。
    ///
    /// 任一字节差异返回 `Some(false)`（命中风险）；全部一致返回 `Some(true)`；
    /// 映射不可读、读取失败或基线为空返回 `None`（无法判定）。
    #[poly]
    fn verify_baseline(baseline: &SnapshotBaseline) -> Option<bool> {
        let maps = read_self_maps()?;
        let mut buffer = Vec::new();
        let mut compared = false;

        for segment in &baseline.segments {
            if segment.bytes.is_empty() {
                continue;
            }
            let mut offset = 0usize;
            while offset < segment.bytes.len() {
                let want = (segment.bytes.len() - offset).min(COMPARE_CHUNK);
                buffer.resize(want, 0u8);
                let addr = segment.start.checked_add(offset)?;
                read_process_memory(addr, &mut buffer, &maps)?;
                if !chunk_matches(&segment.bytes[offset..offset + want], &buffer) {
                    return Some(false);
                }
                compared = true;
                offset += want;
            }
        }

        if compared { Some(true) } else { None }
    }

    /// Linux / Android 上的默认快照探针实现。
    ///
    /// 使用 `Mutex::lock` 串行化并发调用：首个线程建立基线，其余线程等待后
    /// 直接与同一基线比较。
    #[poly]
    pub(super) fn text_snapshot_linux() -> Option<u64> {
        let mut guard = SNAPSHOT.lock();
        if guard.is_none() {
            let baseline = capture_baseline()?;
            *guard = Some(baseline);
            return Some(encode_pass(true));
        }
        let baseline = guard.as_ref()?;
        let matches = verify_baseline(baseline)?;
        Some(encode_pass(matches))
    }

    /// 分块快照的一个 tick：读取并比较本轮选中的块。
    ///
    /// 返回 `Some(true)` 表示本轮可判定块全部一致、`Some(false)` 表示发现差异、
    /// `None` 表示本轮选中的块全部不可读（无法判定）。不可读块跳过，至少一个
    /// 块可读才给出结论。
    #[poly]
    pub(crate) fn chunked_check_tick(
        snapshot: &mut ChunkedSnapshot,
        maps: &[MapEntry],
        random_pick: usize,
    ) -> Option<bool> {
        let indices = snapshot.tick_indices(random_pick);
        let mut judged = false;
        let mut pass = true;

        for index in indices {
            let Some(chunk) = snapshot.chunks.get(index) else {
                continue;
            };
            let mut current = alloc::vec![0u8; chunk.bytes.len()];
            if read_process_memory(chunk.addr, &mut current, maps).is_none() {
                continue;
            }
            judged = true;
            if !chunk_matches(&chunk.bytes, &current) {
                pass = false;
                break;
            }
        }

        if judged { Some(pass) } else { None }
    }
}

/// 检查自身可执行映像自首次调用以来是否被修改（内存快照基线）。
///
/// 首次调用读取 `/proc/self/maps` 中属于自身可执行文件（`/proc/self/exe`）的
/// 可读且非可写映射（`r-x` / `r--`，自动排除 vdso、匿名映射与 JIT），保存其
/// 字节作为基线并返回通过令牌；**首次调用只能建立基线，无法发现基线建立前
/// 已存在的 patch**。后续调用重新读取并逐字节比较，返回 `Some(token)` 时，
/// 校验令牌为 `true` 表示未发现差异（通过），`false` 表示字节发生变化（风险）。
///
/// 受监控总大小超过 4 MiB、`/proc/self/maps` 读取/解析失败、映射不可读、
/// 基线建立失败或当前目标不是 Linux / Android 时返回 `None`（无法判定）。
/// 并发调用经 `Mutex` 串行化，后续调用与同一基线比较。探针也不检测在该函数
/// 两次调用之间被临时修改并恢复的 patch。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub fn text_snapshot() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        imp::text_snapshot_linux()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib_unknown_opaque::verify;

    #[test]
    fn chunked_snapshot_splits_and_rotates() {
        let bytes: Vec<u8> = (0..10u8).collect();
        let mut snapshot =
            ChunkedSnapshot::from_segment(0x1000, &bytes, 4, 4).expect("valid snapshot");
        assert_eq!(snapshot.chunks.len(), 3);
        assert_eq!(snapshot.chunks[0].addr, 0x1000);
        assert_eq!(snapshot.chunks[0].bytes, [0, 1, 2, 3]);
        assert_eq!(snapshot.chunks[1].addr, 0x1004);
        assert_eq!(snapshot.chunks[1].bytes, [4, 5, 6, 7]);
        assert_eq!(snapshot.chunks[2].addr, 0x1008);
        assert_eq!(snapshot.chunks[2].bytes, [8, 9]);

        let first = snapshot.tick_indices(2);
        assert_eq!(first, [0, 1, 2, 2]);
        assert_eq!(snapshot.cursor, 0);
        let second = snapshot.tick_indices(0);
        assert_eq!(second, [0, 1, 2, 0]);

        assert!(ChunkedSnapshot::from_segment(0, &bytes, 0, 1).is_none());
        assert!(ChunkedSnapshot::from_segment(0, &bytes, 4, 0).is_none());
        assert!(ChunkedSnapshot::from_segment(0, &[], 4, 1).is_none());
    }

    #[test]
    fn chunked_snapshot_rotation_cursor_wraps() {
        let bytes: Vec<u8> = (0..24u8).collect();
        let mut snapshot = ChunkedSnapshot::from_segment(0, &bytes, 4, 2).expect("valid snapshot");
        assert_eq!(snapshot.chunks.len(), 6);
        assert_eq!(snapshot.tick_indices(5), [0, 1, 5]);
        assert_eq!(snapshot.cursor, 2);
        assert_eq!(snapshot.tick_indices(1), [2, 3, 1]);
        assert_eq!(snapshot.cursor, 4);
        assert_eq!(snapshot.tick_indices(0), [4, 5, 0]);
        assert_eq!(snapshot.cursor, 0);
    }

    #[test]
    fn chunked_bytes_compare_detects_boundary_changes() {
        let baseline: Vec<u8> = (0..500usize).map(|value| value as u8).collect();
        let mut current = baseline.clone();
        assert!(chunked_bytes_match(&baseline, &current, 256));
        assert!(chunked_bytes_match(&baseline, &current, CHUNK_SIZE));

        current[255] ^= 1;
        assert!(!chunked_bytes_match(&baseline, &current, 256));
        current[255] ^= 1;
        current[256] ^= 1;
        assert!(!chunked_bytes_match(&baseline, &current, 256));
        assert!(!chunked_bytes_match(&baseline, &baseline[..499], 256));
        assert!(!chunked_bytes_match(&baseline, &baseline, 0));
    }

    #[test]
    fn chunk_matches_compares_synthetic_data() {
        assert!(chunk_matches(b"", b""));
        assert!(chunk_matches(b"abcd", b"abcd"));
        assert!(!chunk_matches(b"abcd", b"abce"));
        assert!(!chunk_matches(b"abcd", b"abc"));
    }

    #[test]
    fn text_snapshot_token_verifies_when_decidable() {
        if let Some(token) = text_snapshot() {
            assert!(verify(token).is_ok());
        }
        if let Some(token) = text_snapshot() {
            assert!(verify(token).is_ok());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn text_snapshot_clean_after_baseline() {
        let first = text_snapshot();
        if let Some(token) = first {
            assert!(verify(token).unwrap().0, "baseline setup should pass");
            let second = text_snapshot().expect("second snapshot decidable");
            assert!(verify(second).unwrap().0, "unchanged memory should match");
        }
    }
}
