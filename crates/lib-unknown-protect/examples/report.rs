// SPDX-License-Identifier: MPL-2.0

//! 分批依次执行并以对齐表格打印 `lib-unknown-protect` 中所有已启用探针的结果。
//!
//! 运行全部探针：
//!
//! ```text
//! cargo run -p lib-unknown-protect --example report --all-features
//! ```
//!
//! 也可仅启用部分特性运行（如 `--features protect-vm`）。输出按
//! `detect::dbg` / `detect::sandbox` / `detect::vm` / `detect::hook` 分批执行，
//! 只列出并调用当前目标 OS/架构下已编译的探针；每批结束后以对齐表格打印并刷新
//! 标准输出。表格列为 `probe` 与 `status`：`pass` 表示检查通过、无风险，
//! `risk` 表示命中风险，`none` 表示运行时无法判定，`error` 表示令牌校验失败。
//!
//! `detect::hook` 表同时包含独立探针行（`unexpected_libs` 先显式建立基线再
//! 复位）与底部 `synthetic.pattern.*` 合成样本行；合成行使用内置**合成字节**，
//! 预期输出为 `risk`，不代表当前进程存在注入。

#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
use lib_unknown_opaque::verify;

#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
type Row = (&'static str, &'static str);

#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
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
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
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

#[cfg(feature = "protect-hook")]
fn report_patch(
    rows: &mut Vec<Row>,
    name: &'static str,
    bytes: &[u8],
    arch: lib_unknown_protect::detect::hook::pattern::Arch,
) {
    let info = lib_unknown_protect::detect::hook::pattern::classify_patch(bytes, arch);
    let status = match info.shape {
        lib_unknown_protect::detect::hook::pattern::PatchShape::None => "pass",
        lib_unknown_protect::detect::hook::pattern::PatchShape::Unknown => "none",
        _ => "risk",
    };
    rows.push((name, status));
}

#[cfg(any(
    feature = "protect-dbg",
    feature = "protect-sandbox",
    feature = "protect-vm",
    feature = "protect-hook"
))]
fn flush_stdout() {
    use std::io::Write;

    let _ = std::io::stdout().flush();
}

#[cfg(feature = "protect-dbg")]
fn report_dbg() {
    use lib_unknown_protect::detect::dbg;

    let mut rows = Vec::new();

    #[cfg(all(
        unix,
        any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "loongarch64"
                )
            ),
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    report(&mut rows, "detect.dbg.env", dbg::env());

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        report(&mut rows, "detect.dbg.tracer_pid", dbg::tracer_pid());
        report(&mut rows, "detect.dbg.wchan", dbg::wchan());
        report(
            &mut rows,
            "detect.dbg.suspicious_dylibs",
            dbg::suspicious_dylibs(),
        );
        report(
            &mut rows,
            "detect.dbg.ptrace_traceme",
            dbg::ptrace_traceme(),
        );
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        report(
            &mut rows,
            "detect.dbg.is_debugger_present",
            dbg::is_debugger_present(),
        );
        report(
            &mut rows,
            "detect.dbg.remote_debugger_present",
            dbg::remote_debugger_present(),
        );
        report(&mut rows, "detect.dbg.debug_port", dbg::debug_port());
        report(&mut rows, "detect.dbg.debug_object", dbg::debug_object());
        report(&mut rows, "detect.dbg.debug_flags", dbg::debug_flags());
        report(
            &mut rows,
            "detect.dbg.peb_being_debugged",
            dbg::peb_being_debugged(),
        );
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        report(
            &mut rows,
            "detect.dbg.peb_nt_global_flag",
            dbg::peb_nt_global_flag(),
        );
        #[cfg(target_arch = "x86_64")]
        report(
            &mut rows,
            "detect.dbg.hardware_breakpoints",
            dbg::hardware_breakpoints(),
        );
    }

    if rows.is_empty() {
        return;
    }
    print_table("detect::dbg", &rows);
    flush_stdout();
}

#[cfg(all(
    feature = "protect-sandbox",
    any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    )
))]
fn report_sandbox() {
    use lib_unknown_protect::detect::sandbox;

    let mut rows = Vec::new();
    report(
        &mut rows,
        "detect.sandbox.clock_drift",
        sandbox::clock_drift(),
    );

    print_table("detect::sandbox", &rows);
    flush_stdout();
}

#[cfg(feature = "protect-vm")]
fn report_vm() {
    use lib_unknown_protect::detect::vm;

    let mut rows = Vec::new();

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        report(
            &mut rows,
            "detect.vm.hypervisor_signature",
            vm::hypervisor_signature(),
        );
        report(
            &mut rows,
            "detect.vm.hypervisor_leaf_consistent",
            vm::hypervisor_leaf_consistent(),
        );
        report(
            &mut rows,
            "detect.vm.cpuid_vbox_hypervisor",
            vm::cpuid_vbox_hypervisor(),
        );
        report(
            &mut rows,
            "detect.vm.cpuid_virtual_brand",
            vm::cpuid_virtual_brand(),
        );
        report(
            &mut rows,
            "detect.vm.cpuid_identity_consistent",
            vm::cpuid_identity_consistent(),
        );
    }

    #[cfg(target_arch = "x86_64")]
    {
        report(&mut rows, "detect.vm.bt_flags", vm::bt_flags());
        report(&mut rows, "detect.vm.fprem_pc", vm::fprem_pc());
        report(&mut rows, "detect.vm.fsin_inf", vm::fsin_inf());
        report(&mut rows, "detect.vm.stack_overflow", vm::stack_overflow());
        report(
            &mut rows,
            "detect.vm.x87_control_word_anomaly",
            vm::x87_control_word_anomaly(),
        );
        report(
            &mut rows,
            "detect.vm.vex_three_operand",
            vm::vex_three_operand(),
        );
        report(&mut rows, "detect.vm.vminss_daz", vm::vminss_daz());
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    report(
        &mut rows,
        "detect.vm.lse_signed_minmax",
        vm::lse_signed_minmax(),
    );

    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))]
    {
        report(
            &mut rows,
            "detect.vm.dmi_fingerprint",
            vm::dmi_fingerprint(),
        );
        report(
            &mut rows,
            "detect.vm.pci_virtual_device",
            vm::pci_virtual_device(),
        );
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        report(
            &mut rows,
            "detect.vm.windows_scsi_vbox_device",
            vm::windows_scsi_vbox_device(),
        );
        report(
            &mut rows,
            "detect.vm.windows_vbox_usb_device",
            vm::windows_vbox_usb_device(),
        );
        report(
            &mut rows,
            "detect.vm.windows_storage_vbox_ident",
            vm::windows_storage_vbox_ident(),
        );
        report(
            &mut rows,
            "detect.vm.windows_acpi_hypervisor_vendor",
            vm::windows_acpi_hypervisor_vendor(),
        );
        report(
            &mut rows,
            "detect.vm.windows_acpi_oem_fingerprint",
            vm::windows_acpi_oem_fingerprint(),
        );
        report(
            &mut rows,
            "detect.vm.windows_guest_additions_registry",
            vm::windows_guest_additions_registry(),
        );
        report(
            &mut rows,
            "detect.vm.windows_guest_additions_files",
            vm::windows_guest_additions_files(),
        );
        report(
            &mut rows,
            "detect.vm.windows_mac_oui_virtualbox",
            vm::windows_mac_oui_virtualbox(),
        );
        report(
            &mut rows,
            "detect.vm.windows_vbox_shared_folder",
            vm::windows_vbox_shared_folder(),
        );
        report(
            &mut rows,
            "detect.vm.windows_vbox_ga_iso_label",
            vm::windows_vbox_ga_iso_label(),
        );
        report(&mut rows, "detect.vm.wmf.check", vm::wmf::check());
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    report(
        &mut rows,
        "detect.vm.arm64_dt_hypervisor",
        vm::arm64_dt_hypervisor(),
    );

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    report(
        &mut rows,
        "detect.vm.sysfs_hypervisor_type",
        vm::sysfs_hypervisor_type(),
    );

    #[cfg(target_os = "macos")]
    report(
        &mut rows,
        "detect.vm.hypervisor_present",
        vm::hypervisor_present(),
    );

    if rows.is_empty() {
        return;
    }
    print_table("detect::vm", &rows);
    flush_stdout();
}

#[cfg(feature = "protect-hook")]
fn report_hook() {
    use lib_unknown_protect::detect::hook;

    let mut rows = Vec::new();

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        let _ = hook::unix::maps::init_baseline();
        report(&mut rows, "detect.hook.unix.maps", hook::unix::maps::maps());
        report(
            &mut rows,
            "detect.hook.unix.maps_suspicious",
            hook::unix::maps::maps_suspicious(),
        );
        report(
            &mut rows,
            "detect.hook.unix.anonymous_rwx",
            hook::unix::maps::anonymous_rwx(),
        );
        report(
            &mut rows,
            "detect.hook.unix.unexpected_libs",
            hook::unix::maps::unexpected_libs(),
        );
        let _ = hook::unix::maps::reset_baseline();
        report(&mut rows, "detect.hook.unix.fd", hook::unix::fd::fd());
        report(
            &mut rows,
            "detect.hook.linux.prologue_self",
            hook::linux::integrity::prologue_self(),
        );
        report(
            &mut rows,
            "detect.hook.linux.prologue_libs",
            hook::linux::integrity::prologue_libs(),
        );
        report(
            &mut rows,
            "detect.hook.linux.text_integrity",
            hook::linux::integrity::text_integrity(),
        );
        report(
            &mut rows,
            "detect.hook.linux.page_private",
            hook::linux::smaps::page_private(),
        );
        report(&mut rows, "detect.hook.linux.got", hook::linux::got::got());
        report(
            &mut rows,
            "detect.hook.android.named_pages",
            hook::android::named_pages(),
        );
        report(
            &mut rows,
            "detect.hook.android.maps_features",
            hook::android::maps_features(),
        );
        report(
            &mut rows,
            "detect.hook.android.plt_got",
            hook::android::plt_got(),
        );
        report(
            &mut rows,
            "detect.hook.android.plt_got_all_ns",
            hook::android::plt_got_with_policy(hook::android::NamespacePolicy::All),
        );
    }

    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        report(
            &mut rows,
            "detect.hook.macos.text_permissions",
            hook::macos::text_permissions(),
        );
        report(
            &mut rows,
            "detect.hook.macos.dyld_images",
            hook::macos::dyld_images(),
        );
        report(
            &mut rows,
            "detect.hook.macos.csops_status",
            hook::macos::csops_status(),
        );
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        report(
            &mut rows,
            "detect.hook.windows.ntdll_stubs",
            hook::windows::exports::ntdll_stubs(),
        );
        report(
            &mut rows,
            "detect.hook.windows.export_prologue",
            hook::windows::exports::export_prologue(),
        );
        report(
            &mut rows,
            "detect.hook.windows.dbg_api_integrity",
            hook::windows::exports::dbg_api_integrity(),
        );
        report(
            &mut rows,
            "detect.hook.windows.eat",
            hook::windows::tables::eat(),
        );
        report(
            &mut rows,
            "detect.hook.windows.iat",
            hook::windows::tables::iat(),
        );
        report(
            &mut rows,
            "detect.hook.windows.private_exec_pages",
            hook::windows::memory::private_exec_pages(),
        );
        report(
            &mut rows,
            "detect.hook.windows.text_integrity",
            hook::windows::memory::text_integrity(),
        );
    }

    // 以下为合成输入，预期输出 risk；不代表当前进程存在注入。
    const X64_REL32_JMP: [u8; 5] = [0xE9, 0x00, 0x00, 0x00, 0x00];
    const X64_SUBHOOK_JMP64: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x10, 0x00, 0x00, 0xC3,
    ];
    const ARM64_LDR_BR: [u8; 8] = [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6];
    const ARM_LDR_PC: [u8; 4] = [0x04, 0xF0, 0x1F, 0xE5];
    use lib_unknown_protect::detect::hook::pattern::Arch;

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
    flush_stdout();
}

fn main() {
    #[cfg(feature = "protect-dbg")]
    report_dbg();

    #[cfg(all(
        feature = "protect-sandbox",
        any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "loongarch64"
                )
            ),
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            all(
                windows,
                any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
            )
        )
    ))]
    report_sandbox();

    #[cfg(feature = "protect-vm")]
    report_vm();

    #[cfg(feature = "protect-hook")]
    report_hook();
}
