//! 运行时 hook 与完整性探针。
//!
//! 所有探针均独立返回 `Option<u64>`：`Some(token)` 为 `lib-unknown-opaque` 的不透明
//! 谓词令牌，经校验后布尔值为 `true` 表示检查通过、未发现风险，`false` 表示
//! 命中风险或核心输入被截断/缺失；`None` 表示平台不支持、权限不足、辅助数据
//! 缺失或环境无法安全判定，调用方不得将 `None` 当作检查通过。
//!
//! 本模块仅提供独立探针，不提供跨探针聚合或评分入口。
//!
//! 本模块为默认关闭的高危对抗特性，需启用 `protect-hook`。
//!
//! # 探针分组
//!
//! - [pattern 模块](crate::detect::hook::pattern)：平台无关的 patch 形态分类、跳转链解析、框架签名与 trampoline
//!   验证纯逻辑原语；
//! - [unix 模块](crate::detect::hook::unix)：`/proc/self/maps` 与 fd 探针；
//! - [linux 模块](crate::detect::hook::linux)：函数序言与全可执行段磁盘↔内存比对、smaps 私有页与 GOT/PLT
//!   校验；
//! - [windows 模块](crate::detect::hook::windows)：ntdll/导出序言 diff、固定调试 API 清单完整性、EAT/IAT
//!   校验、私有可执行页与全 `.text` 完整性；
//! - [macos 模块](crate::detect::hook::macos)：`__TEXT` 权限、dyld 镜像与 csops；
//! - [android 模块](crate::detect::hook::android)：命名页、maps 特征与 PLT/GOT 三重校验。
//!
//! 每个探针的详细语义、误报边界与验证状态见 `HOOK_PROBES.md`。

use lib_unknown_sys as _;
mod contracts;

pub mod pattern;

pub mod android;
pub mod linux;
pub mod macos;
pub mod unix;
pub mod windows;

pub use pattern::classify_patch;
