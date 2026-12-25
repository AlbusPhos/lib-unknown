// SPDX-License-Identifier: MPL-2.0

//! 以对齐表格打印独立 `detect::hook` 探针与 `pattern::classify_patch` 的当前结果。
//!
//! 运行：
//!
//! ```text
//! cargo run -p lib-unknown-protect --example hook_report --features protect-hook
//! ```
//!
//! 表格列为 `probe` 与 `status`：`pass` 表示检查通过、无风险，`risk` 表示命中
//! 风险或检测到可疑 patch 形态，`none` 表示无法判定（含 `Option::None` 与当前
//! 分类器尚未识别的形态），`error` 表示令牌校验失败。`hook.*` 行是当前进程上
//! 各独立探针的真实结果（`unexpected_libs` 先显式建立基线再复位）；底部
//! `synthetic.pattern.classify_patch.*` 行使用内置的**合成示例字节**，因此预期
//! 输出为 `risk`，不代表当前进程存在注入；具体结果仍取决于 `pattern` 实现。

#[cfg(feature = "protect-hook")]
use lib_unknown_opaque::verify;
#[cfg(feature = "protect-hook")]
use lib_unknown_protect::detect::hook;
#[cfg(feature = "protect-hook")]
use lib_unknown_protect::detect::hook::pattern::{Arch, PatchShape, classify_patch};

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

    let _ = hook::unix::maps::init_baseline();
    report_token(&mut rows, "hook.unix.maps", hook::unix::maps::maps());
    report_token(
        &mut rows,
        "hook.unix.maps_suspicious",
        hook::unix::maps::maps_suspicious(),
    );
    report_token(
        &mut rows,
        "hook.unix.anonymous_rwx",
        hook::unix::maps::anonymous_rwx(),
    );
    report_token(
        &mut rows,
        "hook.unix.unexpected_libs",
        hook::unix::maps::unexpected_libs(),
    );
    let _ = hook::unix::maps::reset_baseline();
    report_token(&mut rows, "hook.unix.fd", hook::unix::fd::fd());

    report_token(
        &mut rows,
        "hook.linux.prologue_self",
        hook::linux::integrity::prologue_self(),
    );
    report_token(
        &mut rows,
        "hook.linux.prologue_libs",
        hook::linux::integrity::prologue_libs(),
    );
    report_token(
        &mut rows,
        "hook.linux.text_integrity",
        hook::linux::integrity::text_integrity(),
    );
    report_token(
        &mut rows,
        "hook.linux.page_private",
        hook::linux::smaps::page_private(),
    );
    report_token(&mut rows, "hook.linux.got", hook::linux::got::got());

    report_token(
        &mut rows,
        "hook.android.named_pages",
        hook::android::named_pages(),
    );
    report_token(
        &mut rows,
        "hook.android.maps_features",
        hook::android::maps_features(),
    );
    report_token(&mut rows, "hook.android.plt_got", hook::android::plt_got());
    report_token(
        &mut rows,
        "hook.android.plt_got_all_ns",
        hook::android::plt_got_with_policy(hook::android::NamespacePolicy::All),
    );

    report_token(
        &mut rows,
        "hook.macos.text_permissions",
        hook::macos::text_permissions(),
    );
    report_token(
        &mut rows,
        "hook.macos.dyld_images",
        hook::macos::dyld_images(),
    );
    report_token(
        &mut rows,
        "hook.macos.csops_status",
        hook::macos::csops_status(),
    );

    report_token(
        &mut rows,
        "hook.windows.ntdll_stubs",
        hook::windows::exports::ntdll_stubs(),
    );
    report_token(
        &mut rows,
        "hook.windows.export_prologue",
        hook::windows::exports::export_prologue(),
    );
    report_token(
        &mut rows,
        "hook.windows.dbg_api_integrity",
        hook::windows::exports::dbg_api_integrity(),
    );
    report_token(&mut rows, "hook.windows.eat", hook::windows::tables::eat());
    report_token(&mut rows, "hook.windows.iat", hook::windows::tables::iat());
    report_token(
        &mut rows,
        "hook.windows.private_exec_pages",
        hook::windows::memory::private_exec_pages(),
    );
    report_token(
        &mut rows,
        "hook.windows.text_integrity",
        hook::windows::memory::text_integrity(),
    );

    // 以下为合成输入，预期输出 risk；不代表当前进程存在注入。
    report_patch(
        &mut rows,
        "synthetic.pattern.x64_rel32_jmp",
        &X64_REL32_JMP,
        Arch::X86_64,
    );
    report_patch(
        &mut rows,
        "synthetic.pattern.x64_subhook_jmp64",
        &X64_SUBHOOK_JMP64,
        Arch::X86_64,
    );
    report_patch(
        &mut rows,
        "synthetic.pattern.arm64_ldr_br",
        &ARM64_LDR_BR,
        Arch::Aarch64,
    );
    report_patch(
        &mut rows,
        "synthetic.pattern.arm_ldr_pc",
        &ARM_LDR_PC,
        Arch::Arm,
    );

    print_table("detect::hook", &rows);
}

fn main() {
    #[cfg(feature = "protect-hook")]
    report_hook();
}
