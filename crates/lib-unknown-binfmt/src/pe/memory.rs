// SPDX-License-Identifier: MPL-2.0

//! 基于 RVA 读取器的 PE 导出表解析（零分配）。

use lib_unknown_polymorphism::poly;

/// 按 RVA 读取字节的视图抽象。
///
/// 实现者可以把 RVA 映射到磁盘文件偏移（`PeFile`）或内存模块基址 + RVA
/// （Windows `ReadProcessMemory` / 裸地址适配）。
pub trait RvaReader {
    /// 从 `rva` 读取至多 `out.len()` 字节，返回实际读取字节数。
    fn read_rva(&self, rva: u32, out: &mut [u8]) -> Option<usize>;
}

fn read_u8<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u8> {
    let mut buf = [0u8; 1];
    (reader.read_rva(rva, &mut buf)? == 1).then_some(buf[0])
}

fn read_u16<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u16> {
    let mut buf = [0u8; 2];
    (reader.read_rva(rva, &mut buf)? == 2).then_some(u16::from_le_bytes(buf))
}

fn read_u32<R: RvaReader + ?Sized>(reader: &R, rva: u32) -> Option<u32> {
    let mut buf = [0u8; 4];
    (reader.read_rva(rva, &mut buf)? == 4).then_some(u32::from_le_bytes(buf))
}

fn checked_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}

/// 已解析的 PE 导出目录字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportDirectory {
    /// 导出目录 RVA。
    pub rva: u32,
    /// 导出目录大小。
    pub size: u32,
    /// 序号基值。
    pub base: u32,
    /// 函数 RVA 表项数。
    pub num_functions: u32,
    /// 名称表项数。
    pub num_names: u32,
    /// 函数 RVA 表 RVA。
    pub functions_rva: u32,
    /// 名称 RVA 表 RVA。
    pub names_rva: u32,
    /// 名称序号表 RVA。
    pub ordinals_rva: u32,
}

/// 读取 PE 头并定位导出目录。
#[must_use]
#[poly]
pub fn export_directory<R: RvaReader + ?Sized>(reader: &R) -> Option<ExportDirectory> {
    if read_u16(reader, 0)? != 0x5a4d {
        return None;
    }
    let e_lfanew = read_u32(reader, 0x3c)?;
    if e_lfanew < 0x40 {
        return None;
    }
    let nt = e_lfanew;
    if read_u32(reader, nt)? != 0x0000_4550 {
        return None;
    }
    let opt = checked_add(nt, 0x18)?;
    let magic = read_u16(reader, opt)?;
    let (num_rva_off, dirs_off) = match magic {
        0x020b => (0x6c_u32, 0x70_u32),
        0x010b => (0x5c_u32, 0x60_u32),
        _ => return None,
    };
    let num_rva = read_u32(reader, checked_add(opt, num_rva_off)?)?;
    if num_rva == 0 {
        return None;
    }
    let dir = checked_add(opt, dirs_off)?;
    let rva = read_u32(reader, dir)?;
    let size = read_u32(reader, checked_add(dir, 4)?)?;
    if rva == 0 || size == 0 {
        return None;
    }
    let header_end = checked_add(rva, 0x28)?;
    if header_end < rva {
        return None;
    }
    let base = read_u32(reader, checked_add(rva, 0x10)?)?;
    let num_functions = read_u32(reader, checked_add(rva, 0x14)?)?;
    let num_names = read_u32(reader, checked_add(rva, 0x18)?)?;
    let functions_rva = read_u32(reader, checked_add(rva, 0x1c)?)?;
    let names_rva = read_u32(reader, checked_add(rva, 0x20)?)?;
    let ordinals_rva = read_u32(reader, checked_add(rva, 0x24)?)?;
    Some(ExportDirectory {
        rva,
        size,
        base,
        num_functions,
        num_names,
        functions_rva,
        names_rva,
        ordinals_rva,
    })
}

fn cstr_rva_eq<R: RvaReader + ?Sized>(reader: &R, rva: u32, expected: &[u8]) -> bool {
    if expected.is_empty() || expected.len() > 512 {
        return false;
    }
    for (index, &want) in expected.iter().enumerate() {
        let Some(addr) = checked_add(rva, index as u32) else {
            return false;
        };
        if read_u8(reader, addr) != Some(want) {
            return false;
        }
    }
    let Some(end) = checked_add(rva, expected.len() as u32) else {
        return false;
    };
    read_u8(reader, end) == Some(0)
}

/// 按名称查找导出函数的 RVA（若 RVA 落在导出目录内则为转发器字符串）。
#[must_use]
#[poly]
pub fn lookup_export_name<R: RvaReader + ?Sized>(reader: &R, name: &[u8]) -> Option<u32> {
    if name.is_empty() || name.len() > 512 {
        return None;
    }
    let dir = export_directory(reader)?;
    if dir.num_names == 0 || dir.num_names > 65_536 || dir.num_functions > 65_536 {
        return None;
    }
    let mut matched_slot = None;
    for index in 0..dir.num_names {
        let name_ptr_rva = checked_add(dir.names_rva, index.checked_mul(4)?)?;
        let name_rva = read_u32(reader, name_ptr_rva)?;
        if name_rva == 0 {
            continue;
        }
        if cstr_rva_eq(reader, name_rva, name) {
            let ordinal_rva = checked_add(dir.ordinals_rva, index.checked_mul(2)?)?;
            matched_slot = Some(u32::from(read_u16(reader, ordinal_rva)?));
            break;
        }
    }
    let slot = matched_slot?;
    if slot >= dir.num_functions {
        return None;
    }
    let func_rva = checked_add(dir.functions_rva, slot.checked_mul(4)?)?;
    read_u32(reader, func_rva)
}

/// 按序号查找导出函数的 RVA。
#[must_use]
#[poly]
pub fn lookup_export_ordinal<R: RvaReader + ?Sized>(reader: &R, ordinal: u32) -> Option<u32> {
    let dir = export_directory(reader)?;
    if dir.num_functions == 0 || dir.num_functions > 65_536 || ordinal < dir.base {
        return None;
    }
    let slot = ordinal.checked_sub(dir.base)?;
    if slot >= dir.num_functions {
        return None;
    }
    let func_rva = checked_add(dir.functions_rva, slot.checked_mul(4)?)?;
    read_u32(reader, func_rva)
}

/// 判断函数 RVA 是否落在导出目录范围内（即 forwarder 字符串）。
#[must_use]
#[poly]
pub fn is_forwarder(directory: &ExportDirectory, function_rva: u32) -> bool {
    function_rva >= directory.rva
        && directory
            .rva
            .checked_add(directory.size)
            .is_some_and(|end| function_rva < end)
}

/// 把转发器字符串读取到调用方缓冲区，返回有效长度（不含 NUL）。
#[must_use]
#[poly]
pub fn read_forwarder_into<R: RvaReader + ?Sized>(
    reader: &R,
    function_rva: u32,
    out: &mut [u8],
) -> Option<usize> {
    if out.is_empty() || function_rva == 0 {
        return None;
    }
    for (index, slot) in out.iter_mut().enumerate() {
        let byte = read_u8(reader, checked_add(function_rva, index as u32)?)?;
        if byte == 0 {
            return Some(index);
        }
        *slot = byte;
    }
    None
}

/// 判断函数 RVA 是否位于转发器范围内并读取转发器字符串。
#[must_use]
#[poly]
pub fn read_forwarder<R: RvaReader + ?Sized>(
    reader: &R,
    function_rva: u32,
    out: &mut [u8],
) -> Option<usize> {
    let dir = export_directory(reader)?;
    if !is_forwarder(&dir, function_rva) {
        return None;
    }
    read_forwarder_into(reader, function_rva, out)
}
