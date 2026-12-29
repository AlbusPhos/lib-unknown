// SPDX-License-Identifier: MPL-2.0

//! PE32/PE32+ 解析（不支持 OS 发现/内存读取）。
//!
//! - 启用 `alloc` 时的 `file` 模块：磁盘字节视图的 PE 头、节、导出、导入、
//!   重定位解析；
//! - 始终可用的 `memory` 模块：基于 `RvaReader` 的零分配内存导出表查询，
//!   供 `lib-unknown-sys` 与 `lib-unknown-protect` 的内存模块视图复用。

#[cfg(feature = "alloc")]
pub mod file;
pub mod memory;
pub mod view;

#[cfg(feature = "alloc")]
pub use file::*;
pub use memory::*;
pub use view::*;

#[cfg(feature = "alloc")]
impl memory::RvaReader for file::PeImage {
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize> {
        let offset = file::rva_to_offset(self, rva)?;
        if out.is_empty() {
            return Some(0);
        }
        if offset >= self.raw.len() {
            return None;
        }
        let count = (self.raw.len() - offset).min(out.len());
        out[..count].copy_from_slice(&self.raw[offset..offset + count]);
        Some(count)
    }

    fn slice_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let offset = file::rva_to_offset(self, rva)?;
        let end = offset.checked_add(len)?;
        self.raw.get(offset..end)
    }
}
