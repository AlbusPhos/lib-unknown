//! 冻结的跨模块共享类型与读取接口。
//!
//! 本文件由集成者独占维护；子模块只能使用其中定义的契约，不得修改。

#![allow(dead_code, missing_docs)]

use alloc::string::String;
use alloc::vec::Vec;

pub(crate) type ProbeFn = fn() -> Option<u64>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X86_64,
    Aarch64,
    Arm,
    Thumb,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framework {
    MinHook,
    Detours,
    PolyHook,
    SafetyHook,
    Dobby,
    Subhook,
    FridaGum,
    ByteHook,
    ShadowHook,
    XHook,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchShape {
    None,
    Rel32Jump,
    Rel8Jump,
    RipIndirectJump,
    RipIndirectCall,
    AbsRegJump,
    PushRet,
    Int3,
    HotPatch,
    SubhookJmp64,
    PolyHookInplace,
    PolyHookShort,
    FridaGumFull,
    SafetyHookFf,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchInfo {
    pub shape: PatchShape,
    pub patch_len: u8,
    pub target: Option<usize>,
    pub confidence: Confidence,
    pub framework: Option<Framework>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JumpNode {
    pub addr: usize,
    pub patch: PatchInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpChain {
    pub nodes: Vec<JumpNode>,
    pub target: Option<usize>,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionKind {
    ModuleImage,
    OtherFileImage,
    PrivateRwx,
    PrivateRx,
    Anonymous,
    Memfd,
    Deleted,
    NonExecutable,
    Unmapped,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: usize,
    pub end: usize,
    pub perms: Perms,
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    pub path: Option<String>,
}

pub(crate) trait ByteReader {
    fn read(&self, addr: usize, out: &mut [u8]) -> Option<usize>;
}
