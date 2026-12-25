// SPDX-License-Identifier: MPL-2.0

//! 黄金字节向量（供 `hook` 编译期/集成测试复用）。
//!
//! 这些常量只描述公开的 patch 前缀与测试用目标地址，不依赖任何具体检测实现。
//! 目标地址采用统一的测试地址（`0x00007F1234567890` 起），避免把真实进程
//! 地址带入 fixture。`MinHook` relay 与 `SafetyHook` FF 在函数头字节层面同形，
//! 需要调用方结合上下文（relay 位于 4KB/64B 槽或蹦床 vs 函数入口）区分。

#![allow(dead_code)]

/// subhook x86/x64 远距 `jmp64` 14B 模板：`push lo32; mov dword [rsp+4], hi32; ret`。
///
/// 编码目标为 `0x0000100000000000`（`hi32 = 0x00001000`, `lo32 = 0`）。
pub const SUBHOOK_14B: [u8; 14] = [
    0x68, 0x00, 0x00, 0x00, 0x00, // push 0x00000000
    0xC7, 0x44, 0x24, 0x04, 0x00, 0x10, 0x00, 0x00, // mov dword [rsp+4], 0x00001000
    0xC3, // ret
];

/// frida-gum x64 FULL redirect 16B 模板：`FF 25 02 00 00 00 0F 0B <abs64>`。
///
/// `0F 0B`（`ud2` 占位）是 gum interceptor 的特征；`abs64` 为测试目标
/// `0x00007F1234567890`。
pub const FRIDA_GUM_16B: [u8; 16] = [
    0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, // jmp qword ptr [rip+2]
    0x0F, 0x0B, // ud2（占位指纹）
    0x90, 0x78, 0x56, 0x34, 0x12, 0x7F, 0x00, 0x00, // 0x00007F1234567890
];

/// PolyHook 2.0 x64 INPLACE 23B 模板。
///
/// 布局：`lea rsp,[rsp-0x80]; push rax; mov rax,abs64; xchg [rsp],rax; ret 0x80`。
/// `abs64` 为测试目标 `0x00007F12345678A0`。
pub const POLYHOOK_INPLACE_23B: [u8; 23] = [
    0x48, 0x8D, 0x64, 0x24, 0x80, // lea rsp, [rsp-0x80]
    0x50, // push rax
    0x48, 0xB8, // mov rax, imm64
    0xA0, 0x78, 0x56, 0x34, 0x12, 0x7F, 0x00, 0x00, // 0x00007F12345678A0
    0x48, 0x87, 0x04, 0x24, // xchg [rsp], rax
    0xC2, 0x80, 0x00, // ret 0x80
];

/// SafetyHook x64 远距就地 FF hook 14B 模板：`FF 25 00 00 00 00 <abs64>`。
///
/// `abs64` 为测试目标 `0x00007F12345678B0`。
pub const SAFETYHOOK_FF_14B: [u8; 14] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp qword ptr [rip+0]
    0xB0, 0x78, 0x56, 0x34, 0x12, 0x7F, 0x00, 0x00, // 0x00007F12345678B0
];

/// MinHook x64 relay 14B 模板：`FF 25 00 00 00 00 <abs64>`。
///
/// 与 [`SAFETYHOOK_FF_14B`] 在字节层面同形；MinHook 中该序列位于 4KB 块内
/// 64B 槽的 relay/蹦床尾部，而不是函数入口。`abs64` 为测试目标
/// `0x00007F12345678C0`。
pub const MINHOOK_RELAY_14B: [u8; 14] = [
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp qword ptr [rip+0]
    0xC0, 0x78, 0x56, 0x34, 0x12, 0x7F, 0x00, 0x00, // 0x00007F12345678C0
];

/// ARM64 `LDR X16, #8; BR X16` 8B 前缀（Substrate / Dobby 远距形态）。
///
/// 指令字：`0x58000050`（`ldr x16, #8`）、`0xD61F0200`（`br x16`）。
/// 后面通常紧跟 8 字节绝对目标地址。
pub const ARM64_LDR_X16_BR_X16_8B: [u8; 8] = [
    0x50, 0x00, 0x00, 0x58, // ldr x16, #8
    0x00, 0x02, 0x1F, 0xD6, // br x16
];

/// ARM64 `LDR X16, #8; RET X16` 8B 前缀（ShadowHook resume_ip 变体）。
///
/// 指令字：`0x58000050`（`ldr x16, #8`）、`0xD65F0200`（`ret x16`）。
pub const ARM64_LDR_X16_RET_X16_8B: [u8; 8] = [
    0x50, 0x00, 0x00, 0x58, // ldr x16, #8
    0x00, 0x02, 0x5F, 0xD6, // ret x16
];

/// ARM64 `ADRP X17 + ADD X17 + BR X17` 12B 示例（Substitute / Dobby 近距形态）。
///
/// 指令字：`0x90000051`（`adrp x17, ...`）、`0x91002231`（`add x17, x17, #8`）、
/// `0xD61F0220`（`br x17`）。页内立即数仅为示例，真实 trampoline 会随目标页变化。
pub const ARM64_ADRP_X17_ADD_X17_BR_X17_12B: [u8; 12] = [
    0x51, 0x00, 0x00, 0x90, // adrp x17, <page>
    0x31, 0x22, 0x00, 0x91, // add x17, x17, #8
    0x20, 0x02, 0x1F, 0xD6, // br x17
];

/// ARM（AArch32）`LDR PC, [PC, #-4]` 4B 模板（指令字 `0xE51FF004`）。
///
/// 常见于 ARM/Thumb inline hook 的字面量池跳转；后面通常紧跟 4 字节绝对目标。
pub const ARM_LDR_PC_PC_M4_4B: [u8; 4] = [
    0x04, 0xF0, 0x1F, 0xE5, // ldr pc, [pc, #-4]
];

/// 正常 x86_64 函数序言（负样本，不应被误判为 trampoline）。
pub const CLEAN_X64_PROLOGUE_16B: [u8; 16] = [
    0x55, // push rbp
    0x48, 0x89, 0xE5, // mov rbp, rsp
    0x48, 0x83, 0xEC, 0x10, // sub rsp, 0x10
    0x89, 0x7D, 0xFC, // mov [rbp-4], edi
    0x89, 0x75, 0xF8, // mov [rbp-8], esi
    0x90, 0x90, // nop padding
];

/// 正常 ARM64 函数序言（负样本：`stp x29, x30, [sp, #-16]!` 等）。
pub const CLEAN_ARM64_PROLOGUE_16B: [u8; 16] = [
    0xFD, 0x7B, 0xBF, 0xA9, // stp x29, x30, [sp, #-16]!
    0xFD, 0x03, 0x00, 0x91, // mov x29, sp
    0xE0, 0x07, 0x00, 0xF9, // str x0, [sp, #8]
    0xC0, 0x03, 0x5F, 0xD6, // ret
];
