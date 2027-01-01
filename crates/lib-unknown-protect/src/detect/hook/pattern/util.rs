// SPDX-License-Identifier: MPL-2.0

//! 平台无关的字节读取、地址运算与 NOP 填充识别辅助。

use lib_unknown_polymorphism::poly;

/// 对 `base` 加上有符号偏移，溢出或结果为负时返回 `None`。
#[poly]
pub(super) fn add_signed(base: usize, offset: i64) -> Option<usize> {
    if offset >= 0 {
        base.checked_add(usize::try_from(offset).ok()?)
    } else {
        let magnitude = usize::try_from(offset.unsigned_abs()).ok()?;
        base.checked_sub(magnitude)
    }
}

/// 把 `bits` 位二补码值符号扩展到 `i64`。
#[poly]
pub(super) fn sign_extend(value: u64, bits: u32) -> i64 {
    if bits == 0 {
        return 0;
    }
    if bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// 读取小端 `u16`。
#[poly]
pub(super) fn read_u16_le_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

/// 读取小端 `u32`。
#[poly]
pub(super) fn read_u32_le_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// 读取小端 `i32`。
#[poly]
pub(super) fn read_i32_le_at(bytes: &[u8], offset: usize) -> Option<i32> {
    read_u32_le_at(bytes, offset).map(|value| value as i32)
}

/// 读取小端 `u64`。
#[poly]
pub(super) fn read_u64_le_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}

/// 从候选字节窗口中的 `slot` 地址读取内联指针（`width` 为 4 或 8 字节）。
#[poly]
pub(super) fn read_inline_pointer(
    bytes: &[u8],
    base_addr: usize,
    slot_addr: usize,
    width: usize,
) -> Option<usize> {
    let offset = slot_addr.checked_sub(base_addr)?;
    if width == 4 {
        let value = read_u32_le_at(bytes, offset)?;
        usize::try_from(value).ok()
    } else if width == 8 {
        let value = read_u64_le_at(bytes, offset)?;
        usize::try_from(value).ok()
    } else {
        None
    }
}

/// 规范 x86 NOP 填充序列（按长度从长到短匹配）。
const NOP_PATTERNS: &[&[u8]] = &[
    &[0x66, 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
    &[0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00],
    &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
    &[0x0F, 0x1F, 0x44, 0x00, 0x00],
    &[0x0F, 0x1F, 0x40, 0x00],
    &[0x0F, 0x1F, 0x00],
    &[0x66, 0x90],
    &[0x90],
];

/// 返回起始处一个规范 NOP 的长度；不是规范 NOP 时返回 `None`。
#[poly]
pub(super) fn nop_len(bytes: &[u8]) -> Option<usize> {
    for pattern in NOP_PATTERNS {
        if bytes.starts_with(pattern) {
            return Some(pattern.len());
        }
    }
    None
}

/// 统计起始处连续规范 NOP 的总字节数，并报告是否包含多字节 NOP。
#[poly]
pub(super) fn nop_padding_prefix(bytes: &[u8]) -> (usize, bool) {
    let mut total = 0usize;
    let mut has_multi_byte = false;
    while total < bytes.len() {
        match nop_len(&bytes[total..]) {
            Some(len) => {
                if len > 1 {
                    has_multi_byte = true;
                }
                total += len;
            }
            None => break,
        }
    }
    (total, has_multi_byte)
}
