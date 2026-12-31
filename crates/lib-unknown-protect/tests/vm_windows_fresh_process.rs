// SPDX-License-Identifier: MPL-2.0

//! Windows `detect::vm` 全新进程回归测试。
//!
//! Cargo 为每个集成测试文件启动独立测试进程；本文件只包含一个测试，确保调用
//! `pci_virtual_device()` 时尚未预加载 `cfgmgr32.dll`，验证探针自行从系统目录
//! 加载目标模块并解析导出（而不是因 `resolve_now` 找不到未加载导出返回 `None`）。
//!
//! 本测试是模块加载烟雾测试，不校验 pass/risk 判定结果；真实判定由
//! `examples/report.rs` 在人工环境中对比。

#![cfg(all(
    windows,
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    feature = "protect-detect-vm"
))]
#![allow(missing_docs)]

use lib_unknown_opaque::verify;
use lib_unknown_protect::detect::vm;

#[test]
// [SMOKE] 仅验证新进程可加载并解析导出，不验证 pass/risk 判定；真实判定由 examples/report.rs 人工对比。
fn smoke_pci_virtual_device_loads_cfgmgr32_in_fresh_process() {
    let token = vm::pci_virtual_device()
        .expect("cfgmgr32 should be loaded and its exports resolved in a fresh Windows process");
    assert!(verify(token).is_ok());
}
