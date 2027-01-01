// SPDX-License-Identifier: MPL-2.0

//! trampoline 尾部回跳验证与误命中抑制。

use lib_unknown_polymorphism::poly;

use super::super::contracts::ByteReader;
use super::util::{add_signed, read_i32_le_at, read_u32_le_at, read_u64_le_at};

/// 单次从候选地址读取的最大扫描窗口（字节）。
const SCAN_WINDOW: usize = 256;
/// 原字节之后搜索回跳指令的最大尾部窗口（字节）。
const TAIL_WINDOW: usize = 64;
/// subhook 14 字节回跳模板长度。
const SUBHOOK_LEN: usize = 14;

/// 验证候选 trampoline 是否包含原函数字节并回跳到预期恢复点。
///
/// 从 `candidate` 起读取至多 `SCAN_WINDOW` 字节，搜索 `original_bytes` 的
/// 精确出现位置，再在其尾部窗口中查找 `E9 rel32` 或 subhook 14 字节
/// `68 <lo32> C7 44 24 04 <hi32> C3` 回跳；仅当解码落点等于 `resume_addr`
/// 时返回 `true`。要求原字节与正确回跳同时存在可抑制仅凭偶然跳转造成的
/// 误命中。
///
/// 注意：返回 `false` **不是**「没有 hook」的证据。subhook 在 Linux PIE 等
/// 场景可能创建蹦床失败（无蹦床残留），或 relocated 指令已改写原字节导致
/// 精确匹配失败；本函数只验证给定候选窗口中的正证据。
///
/// # Panics
///
/// 本函数不 panic。
#[poly]
pub(crate) fn validate_trampoline<R: ByteReader + ?Sized>(
    candidate: usize,
    original_bytes: &[u8],
    resume_addr: usize,
    reader: &R,
) -> bool {
    if original_bytes.is_empty() {
        return false;
    }

    let mut buffer = [0u8; SCAN_WINDOW];
    let count = match reader.read(candidate, &mut buffer) {
        Some(count) if count > 0 => count.min(buffer.len()),
        _ => return false,
    };
    let window = &buffer[..count];
    if original_bytes.len() > window.len() {
        return false;
    }

    let mut position = 0usize;
    while position + original_bytes.len() <= window.len() {
        let end = position + original_bytes.len();
        if &window[position..end] == original_bytes
            && has_return_jump(window, candidate, end, resume_addr)
        {
            return true;
        }
        position += 1;
    }
    false
}

/// 在 `tail_start` 之后的尾部窗口中查找落点为 `resume_addr` 的回跳。
///
/// 支持 `E9 rel32`、`EB rel8`、`FF 25` RIP 间接跳转、`68 imm32 C3` 与
/// subhook 14 字节模板回跳。
#[poly]
fn has_return_jump(window: &[u8], base_addr: usize, tail_start: usize, resume_addr: usize) -> bool {
    let limit = tail_start.saturating_add(TAIL_WINDOW).min(window.len());
    let mut position = tail_start;
    while position < limit {
        let here = base_addr.checked_add(position);
        match window[position] {
            0xE9 if position + 5 <= window.len() => {
                if let Some(rel) = read_i32_le_at(window, position + 1) {
                    let target = here
                        .and_then(|addr| addr.checked_add(5))
                        .and_then(|next| add_signed(next, i64::from(rel)));
                    if target == Some(resume_addr) {
                        return true;
                    }
                }
            }
            0xEB if position + 2 <= window.len() => {
                let rel = window[position + 1] as i8 as i64;
                let target = here
                    .and_then(|addr| addr.checked_add(2))
                    .and_then(|next| add_signed(next, rel));
                if target == Some(resume_addr) {
                    return true;
                }
            }
            0xFF if position + 6 <= window.len() && window[position + 1] == 0x25 => {
                if let Some(disp) = read_i32_le_at(window, position + 2) {
                    let slot = here
                        .and_then(|addr| addr.checked_add(6))
                        .and_then(|next| add_signed(next, i64::from(disp)));
                    if let Some(slot) = slot
                        && let Some(offset) = slot.checked_sub(base_addr)
                        && let Some(pointer) = read_u64_le_at(window, offset)
                        && usize::try_from(pointer).ok() == Some(resume_addr)
                    {
                        return true;
                    }
                }
            }
            0x68 if position + 6 <= window.len() && window[position + 5] == 0xC3 => {
                if let Some(imm) = read_u32_le_at(window, position + 1)
                    && usize::try_from(imm).ok() == Some(resume_addr)
                {
                    return true;
                }
            }
            0x68 if position + SUBHOOK_LEN <= window.len()
                && window.get(position + 5..position + 9)
                    == Some([0xC7, 0x44, 0x24, 0x04].as_slice())
                && window[position + 13] == 0xC3 =>
            {
                if let (Some(lo), Some(hi)) = (
                    read_u32_le_at(window, position + 1),
                    read_u32_le_at(window, position + 9),
                ) {
                    let target = ((hi as u64) << 32) | lo as u64;
                    if usize::try_from(target).ok() == Some(resume_addr) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        position += 1;
    }
    false
}
