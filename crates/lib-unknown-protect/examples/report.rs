// SPDX-License-Identifier: MPL-2.0

//! 分批依次执行并以对齐表格打印 `lib-unknown-protect` 中所有已启用探针的结果。
//!
//! 运行全部探针：
//!
//! ```text
//! cargo run -p lib-unknown-protect --example report --all-features
//! ```
//!
//! 也可仅启用部分特性运行（如 `--features protect-anti-vm`）。输出按
//! `anti_dbg` / `anti_sandbox` / `anti_vm` 分批依次执行，每批结束后以对齐表格
//! 打印并刷新标准输出。表格列为 `probe` 与 `status`：`pass` 表示检查通过、
//! 无风险，`risk` 表示命中风险，`none` 表示无法判定，`error` 表示令牌校验失败。
//! 部分探针依赖运行环境与平台，请结合对应平台文档解释结果。

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
use lib_unknown_opaque::verify;

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
type Row = (&'static str, &'static str);

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
fn report(rows: &mut Vec<Row>, name: &'static str, token: Option<u64>) {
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

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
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

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
fn flush_stdout() {
    use std::io::Write;

    let _ = std::io::stdout().flush();
}

#[cfg(feature = "protect-anti-dbg")]
fn report_anti_dbg() {
    use lib_unknown_protect::anti_dbg;

    let mut rows = Vec::new();

    #[cfg(unix)]
    report(&mut rows, "anti_dbg.env", anti_dbg::env());

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        report(&mut rows, "anti_dbg.tracer_pid", anti_dbg::tracer_pid());
        report(&mut rows, "anti_dbg.wchan", anti_dbg::wchan());
        report(
            &mut rows,
            "anti_dbg.suspicious_dylibs",
            anti_dbg::suspicious_dylibs(),
        );
        report(
            &mut rows,
            "anti_dbg.ptrace_traceme",
            anti_dbg::ptrace_traceme(),
        );
    }

    #[cfg(windows)]
    {
        report(
            &mut rows,
            "anti_dbg.is_debugger_present",
            anti_dbg::is_debugger_present(),
        );
        report(
            &mut rows,
            "anti_dbg.remote_debugger_present",
            anti_dbg::remote_debugger_present(),
        );
        report(&mut rows, "anti_dbg.debug_port", anti_dbg::debug_port());
        report(&mut rows, "anti_dbg.debug_object", anti_dbg::debug_object());
        report(&mut rows, "anti_dbg.debug_flags", anti_dbg::debug_flags());
        report(
            &mut rows,
            "anti_dbg.peb_being_debugged",
            anti_dbg::peb_being_debugged(),
        );
        report(
            &mut rows,
            "anti_dbg.peb_nt_global_flag",
            anti_dbg::peb_nt_global_flag(),
        );
        report(
            &mut rows,
            "anti_dbg.hardware_breakpoints",
            anti_dbg::hardware_breakpoints(),
        );
    }

    // `n = 3` 使 Linux/Android 聚合覆盖全部补充探针（其它平台忽略该参数）。
    report(&mut rows, "anti_dbg.check", anti_dbg::check(3));

    print_table("anti_dbg", &rows);
    flush_stdout();
}

#[cfg(feature = "protect-anti-sandbox")]
fn report_anti_sandbox() {
    use lib_unknown_protect::anti_sandbox;

    let mut rows = Vec::new();
    report(
        &mut rows,
        "anti_sandbox.clock_drift",
        anti_sandbox::clock_drift(),
    );

    #[cfg(windows)]
    report(
        &mut rows,
        "anti_sandbox.wmf.check",
        anti_sandbox::wmf::check(),
    );

    print_table("anti_sandbox", &rows);
    flush_stdout();
}

#[cfg(feature = "protect-anti-vm")]
fn report_anti_vm() {
    use lib_unknown_protect::anti_vm;

    let mut rows = Vec::new();
    report(
        &mut rows,
        "anti_vm.hypervisor_signature",
        anti_vm::hypervisor_signature(),
    );
    report(
        &mut rows,
        "anti_vm.hypervisor_leaf_consistent",
        anti_vm::hypervisor_leaf_consistent(),
    );
    report(
        &mut rows,
        "anti_vm.cpuid_virtual_brand",
        anti_vm::cpuid_virtual_brand(),
    );
    report(
        &mut rows,
        "anti_vm.cpuid_identity_consistent",
        anti_vm::cpuid_identity_consistent(),
    );
    report(&mut rows, "anti_vm.bt_flags", anti_vm::bt_flags());
    report(&mut rows, "anti_vm.fprem_pc", anti_vm::fprem_pc());
    report(&mut rows, "anti_vm.fsin_inf", anti_vm::fsin_inf());
    report(
        &mut rows,
        "anti_vm.stack_overflow",
        anti_vm::stack_overflow(),
    );
    report(
        &mut rows,
        "anti_vm.x87_control_word_anomaly",
        anti_vm::x87_control_word_anomaly(),
    );
    report(
        &mut rows,
        "anti_vm.vex_three_operand",
        anti_vm::vex_three_operand(),
    );
    report(&mut rows, "anti_vm.vminss_daz", anti_vm::vminss_daz());
    report(
        &mut rows,
        "anti_vm.lse_signed_minmax",
        anti_vm::lse_signed_minmax(),
    );
    report(
        &mut rows,
        "anti_vm.dmi_fingerprint",
        anti_vm::dmi_fingerprint(),
    );
    report(
        &mut rows,
        "anti_vm.pci_virtual_device",
        anti_vm::pci_virtual_device(),
    );
    report(
        &mut rows,
        "anti_vm.arm64_dt_hypervisor",
        anti_vm::arm64_dt_hypervisor(),
    );
    report(
        &mut rows,
        "anti_vm.sysfs_hypervisor_type",
        anti_vm::sysfs_hypervisor_type(),
    );
    report(
        &mut rows,
        "anti_vm.windows_acpi_hypervisor_vendor",
        anti_vm::windows_acpi_hypervisor_vendor(),
    );
    report(
        &mut rows,
        "anti_vm.hypervisor_present",
        anti_vm::hypervisor_present(),
    );

    print_table("anti_vm", &rows);
    flush_stdout();
}

fn main() {
    #[cfg(feature = "protect-anti-dbg")]
    report_anti_dbg();

    #[cfg(feature = "protect-anti-sandbox")]
    report_anti_sandbox();

    #[cfg(feature = "protect-anti-vm")]
    report_anti_vm();
}
