// SPDX-License-Identifier: MPL-2.0

//! 以对齐表格打印 `detect::hook` 聚合入口与 `pattern::classify_patch` 的当前结果。
//!
//! 运行：
//!
//! ```text
//! cargo run -p lib-unknown-protect --example hook_report --features protect-hook
//! ```
//!
//! 表格列为 `probe` 与 `status`：`pass` 表示检查通过、无风险，`risk` 表示命中
//! 风险或检测到可疑 patch 形态，`none` 表示无法判定（含 `Option::None` 与当前
//! 分类器尚未识别的形态），`error` 表示令牌校验失败。具体分类结果取决于
//! `pattern` 实现与运行环境，本示例不解释探针命中的具体攻击来源。

#[cfg(feature = "protect-hook")]
use lib_unknown_opaque::verify;

#[cfg(feature = "protect-hook")]
use lib_unknown_protect::detect::hook::pattern::{Arch, PatchShape, classify_patch};

#[cfg(feature = "protect-hook")]
use lib_unknown_protect::detect::hook::check;

#[cfg(feature = "protect-hook")]
type Row = (&'static str, &'static str);

#[cfg(feature = "protect-hook")]
fn report_token(rows: &mut Vec<Row>, name: &'static str, token: Option<u64>) {
    let status = match token {
        None => "none",
        Some(token) => match verify(token) {
            Ok((true, _)) => "pass",
            Ok((false, _)) => "risk",
            Err(_) => "error",
        },
    };
    rows.push((name, status));
}

#[cfg(feature = "protect-hook")]
fn report_patch(rows: &mut Vec<Row>, name: &'static str, bytes: &[u8], arch: Arch) {
    let info = classify_patch(bytes, arch);
    let status = match info.shape {
        PatchShape::None => "pass",
        PatchShape::Unknown => "none",
        _ => "risk",
    };
    rows.push((name, status));
}

#[cfg(feature = "protect-hook")]
fn print_table(title: &str, rows: &[Row]) {
    const PROBE_HEADER: &str = "probe";
    const STATUS_HEADER: &str = "status";

    let probe_width = rows
        .iter()
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or(0)
        .max(PROBE_HEADER.len());
    let status_width = rows
        .iter()
        .map(|(_, status)| status.len())
        .max()
        .unwrap_or(0)
        .max(STATUS_HEADER.len());
    let border = |left: &str, middle: &str, right: &str| {
        println!(
            "{left}{}{middle}{}{right}",
            "─".repeat(probe_width + 2),
            "─".repeat(status_width + 2)
        );
    };

    println!("== {title} ==");
    border("┌", "┬", "┐");
    println!("│ {PROBE_HEADER:<probe_width$} │ {STATUS_HEADER:<status_width$} │");
    border("├", "┼", "┤");
    for (name, status) in rows {
        println!("│ {name:<probe_width$} │ {status:<status_width$} │");
    }
    border("└", "┴", "┘");
    println!();
}

#[cfg(feature = "protect-hook")]
fn report_hook() {
    const X64_REL32_JMP: [u8; 5] = [0xE9, 0x00, 0x00, 0x00, 0x00];
    const X64_SUBHOOK_JMP64: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x10, 0x00, 0x00, 0xC3,
    ];
    const ARM64_LDR_BR: [u8; 8] = [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6];
    const ARM_LDR_PC: [u8; 4] = [0x04, 0xF0, 0x1F, 0xE5];

    let mut rows = Vec::new();
    report_token(&mut rows, "detect.hook.check(0)", check(0));
    report_token(&mut rows, "detect.hook.check(1)", check(1));
    report_token(&mut rows, "detect.hook.check(3)", check(3));
    report_patch(
        &mut rows,
        "pattern.classify_patch.x64_rel32_jmp",
        &X64_REL32_JMP,
        Arch::X86_64,
    );
    report_patch(
        &mut rows,
        "pattern.classify_patch.x64_subhook_jmp64",
        &X64_SUBHOOK_JMP64,
        Arch::X86_64,
    );
    report_patch(
        &mut rows,
        "pattern.classify_patch.arm64_ldr_br",
        &ARM64_LDR_BR,
        Arch::Aarch64,
    );
    report_patch(
        &mut rows,
        "pattern.classify_patch.arm_ldr_pc",
        &ARM_LDR_PC,
        Arch::Arm,
    );

    print_table("detect::hook", &rows);
}

fn main() {
    #[cfg(feature = "protect-hook")]
    report_hook();
}
