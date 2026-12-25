// SPDX-License-Identifier: MPL-2.0

//! 通用架构/端序类型。

/// 可执行文件目标架构。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// x86 32 位。
    X86,
    /// x86_64。
    X86_64,
    /// ARM（A32）。
    Arm,
    /// Thumb（T16/T32）。
    Thumb,
    /// AArch64。
    Aarch64,
    /// RISC-V 64 位。
    RiscV64,
    /// LoongArch 64 位。
    LoongArch64,
    /// 未知或不支持。
    Unknown,
}

/// 字节序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    /// 小端。
    Little,
    /// 大端。
    Big,
}

/// 指针/地址位宽。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bitness {
    /// 32 位。
    Bits32,
    /// 64 位。
    Bits64,
}
