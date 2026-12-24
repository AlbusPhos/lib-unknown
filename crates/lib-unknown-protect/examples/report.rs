// SPDX-License-Identifier: MPL-2.0

//! 分批依次执行并打印 `lib-unknown-protect` 中所有已启用探针的结果。
//!
//! 运行全部探针：
//!
//! ```text
//! cargo run -p lib-unknown-protect --example report --all-features
//! ```
//!
//! 也可仅启用部分特性运行（如 `--features protect-anti-vm`）。输出按
//! `anti_dbg` / `anti_sandbox` / `anti_vm` 分批依次执行，每批结束后刷新标准输出；
//! 每行 `<探针>=<状态>`：`pass` 表示检查通过、无风险，`risk` 表示命中风险，
//! `none` 表示无法判定，`error` 表示令牌校验失败。部分探针依赖运行环境与平台，
//! 请结合对应平台文档解释结果。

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
fn report(name: &str, token: Option<u64>) {
    let status = match token {
        None => "none",
        Some(token) => match verify(token) {
            Ok((true, _)) => "pass",
            Ok((false, _)) => "risk",
            Err(_) => "error",
        },
    };
    println!("{name}={status}");
}

#[cfg(any(
    feature = "protect-anti-dbg",
    feature = "protect-anti-sandbox",
    feature = "protect-anti-vm"
))]
fn flush_batch() {
    use std::io::Write;

    let _ = std::io::stdout().flush();
}

#[cfg(feature = "protect-anti-dbg")]
fn report_anti_dbg() {
    use lib_unknown_protect::anti_dbg;

    println!("== anti_dbg ==");

    #[cfg(unix)]
    report("anti_dbg.env", anti_dbg::env());

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        report("anti_dbg.tracer_pid", anti_dbg::tracer_pid());
        report("anti_dbg.wchan", anti_dbg::wchan());
        report("anti_dbg.suspicious_dylibs", anti_dbg::suspicious_dylibs());
        report("anti_dbg.ptrace_traceme", anti_dbg::ptrace_traceme());
    }

    #[cfg(windows)]
    {
        report(
            "anti_dbg.is_debugger_present",
            anti_dbg::is_debugger_present(),
        );
        report(
            "anti_dbg.remote_debugger_present",
            anti_dbg::remote_debugger_present(),
        );
        report("anti_dbg.debug_port", anti_dbg::debug_port());
        report("anti_dbg.debug_object", anti_dbg::debug_object());
        report("anti_dbg.debug_flags", anti_dbg::debug_flags());
        report(
            "anti_dbg.peb_being_debugged",
            anti_dbg::peb_being_debugged(),
        );
        report(
            "anti_dbg.peb_nt_global_flag",
            anti_dbg::peb_nt_global_flag(),
        );
        report(
            "anti_dbg.hardware_breakpoints",
            anti_dbg::hardware_breakpoints(),
        );
    }

    // `n = 3` 使 Linux/Android 聚合覆盖全部补充探针（其它平台忽略该参数）。
    report("anti_dbg.check", anti_dbg::check(3));

    flush_batch();
}

#[cfg(feature = "protect-anti-sandbox")]
fn report_anti_sandbox() {
    use lib_unknown_protect::anti_sandbox;

    println!("== anti_sandbox ==");
    report("anti_sandbox.clock_drift", anti_sandbox::clock_drift());

    #[cfg(windows)]
    report("anti_sandbox.wmf.check", anti_sandbox::wmf::check());

    flush_batch();
}

#[cfg(feature = "protect-anti-vm")]
fn report_anti_vm() {
    use lib_unknown_protect::anti_vm;

    println!("== anti_vm ==");

    report(
        "anti_vm.hypervisor_signature",
        anti_vm::hypervisor_signature(),
    );
    report(
        "anti_vm.hypervisor_leaf_consistent",
        anti_vm::hypervisor_leaf_consistent(),
    );
    report(
        "anti_vm.cpuid_virtual_brand",
        anti_vm::cpuid_virtual_brand(),
    );
    report(
        "anti_vm.cpuid_identity_consistent",
        anti_vm::cpuid_identity_consistent(),
    );
    report("anti_vm.bt_flags", anti_vm::bt_flags());
    report("anti_vm.fprem_pc", anti_vm::fprem_pc());
    report("anti_vm.fsin_inf", anti_vm::fsin_inf());
    report("anti_vm.stack_overflow", anti_vm::stack_overflow());
    report(
        "anti_vm.x87_control_word_anomaly",
        anti_vm::x87_control_word_anomaly(),
    );
    report("anti_vm.vex_three_operand", anti_vm::vex_three_operand());
    report("anti_vm.vminss_daz", anti_vm::vminss_daz());
    report("anti_vm.lse_signed_minmax", anti_vm::lse_signed_minmax());
    report("anti_vm.dmi_fingerprint", anti_vm::dmi_fingerprint());
    report("anti_vm.pci_virtual_device", anti_vm::pci_virtual_device());
    report(
        "anti_vm.arm64_dt_hypervisor",
        anti_vm::arm64_dt_hypervisor(),
    );
    report(
        "anti_vm.sysfs_hypervisor_type",
        anti_vm::sysfs_hypervisor_type(),
    );
    report(
        "anti_vm.windows_acpi_hypervisor_vendor",
        anti_vm::windows_acpi_hypervisor_vendor(),
    );
    report("anti_vm.hypervisor_present", anti_vm::hypervisor_present());

    flush_batch();
}

fn main() {
    #[cfg(feature = "protect-anti-dbg")]
    report_anti_dbg();

    #[cfg(feature = "protect-anti-sandbox")]
    report_anti_sandbox();

    #[cfg(feature = "protect-anti-vm")]
    report_anti_vm();
}
