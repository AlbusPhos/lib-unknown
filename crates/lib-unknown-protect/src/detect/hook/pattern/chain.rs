// SPDX-License-Identifier: MPL-2.0

//! 基于 `ByteReader` 的跳转链跟随。

use alloc::vec::Vec;
use lib_unknown_polymorphism::poly;

use super::super::contracts::{Arch, ByteReader, JumpChain, JumpNode, PatchShape};
use super::decode_at;

/// 跟随 `start` 处的跳转链，最多访问 `max_depth` 个跳转节点。
#[poly]
pub(crate) fn resolve_jump_chain<R: ByteReader + ?Sized>(
    reader: &R,
    start: usize,
    arch: Arch,
    max_depth: usize,
) -> JumpChain {
    let mut nodes: Vec<JumpNode> = Vec::new();
    let mut visited: Vec<usize> = Vec::new();
    let mut target: Option<usize> = None;
    let mut truncated = false;

    if max_depth == 0 {
        return JumpChain {
            nodes,
            target,
            truncated,
        };
    }

    let mut current = start;
    let mut buffer = [0u8; 32];

    loop {
        if visited.contains(&current) {
            truncated = true;
            target = Some(current);
            break;
        }
        visited.push(current);

        let read = match reader.read(current, &mut buffer) {
            Some(count) if count > 0 => count.min(buffer.len()),
            _ => break,
        };
        let mut decoded = decode_at(&buffer[..read], arch, current);
        let shape = decoded.info.shape;
        if !is_followable(shape) {
            break;
        }

        if decoded.info.target.is_none()
            && let Some(slot) = decoded.indirect_slot
            && let Some(pointer) = read_pointer(reader, slot, pointer_width(arch))
        {
            decoded.info.target = Some(pointer);
        }

        let Some(next) = decoded.info.target else {
            nodes.push(JumpNode {
                addr: current,
                patch: decoded.info,
            });
            target = None;
            break;
        };

        nodes.push(JumpNode {
            addr: current,
            patch: decoded.info,
        });
        target = Some(next);

        if next == current || visited.contains(&next) {
            truncated = true;
            break;
        }
        if nodes.len() >= max_depth {
            truncated = true;
            break;
        }

        current = next;
    }

    JumpChain {
        nodes,
        target,
        truncated,
    }
}

/// 判断该 patch 形态是否可继续跟随。
#[poly]
fn is_followable(shape: PatchShape) -> bool {
    matches!(
        shape,
        PatchShape::Rel32Jump
            | PatchShape::Rel8Jump
            | PatchShape::RipIndirectJump
            | PatchShape::AbsRegJump
            | PatchShape::PushRet
            | PatchShape::HotPatch
            | PatchShape::SubhookJmp64
            | PatchShape::PolyHookInplace
            | PatchShape::PolyHookShort
            | PatchShape::FridaGumFull
            | PatchShape::SafetyHookFf
    )
}

/// 按架构返回指针槽宽度（字节）。
#[poly]
fn pointer_width(arch: Arch) -> usize {
    match arch {
        Arch::X86 | Arch::Arm | Arch::Thumb => 4,
        Arch::X86_64 | Arch::Aarch64 | Arch::Unknown => 8,
    }
}

/// 从 `reader` 读取 `width` 字节的绝对指针。
#[poly]
fn read_pointer<R: ByteReader + ?Sized>(reader: &R, addr: usize, width: usize) -> Option<usize> {
    let mut raw = [0u8; 8];
    let slice = raw.get_mut(..width)?;
    let count = reader.read(addr, slice)?;
    if count < width {
        return None;
    }
    if width == 4 {
        let value = read_u32(slice)?;
        usize::try_from(value).ok()
    } else if width == 8 {
        let value = read_u64(slice)?;
        usize::try_from(value).ok()
    } else {
        None
    }
}

/// 从 4 字节切片解码 `u32`。
#[poly]
fn read_u32(bytes: &[u8]) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// 从 8 字节切片解码 `u64`。
#[poly]
fn read_u64(bytes: &[u8]) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}
