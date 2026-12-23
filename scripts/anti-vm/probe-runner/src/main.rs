use lib_unknown_opaque::verify;
use lib_unknown_protect::anti_vm;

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

fn main() {
    report(
        "cpuid_hypervisor_signature",
        anti_vm::hypervisor_signature(),
    );
    report(
        "cpuid_hypervisor_leaf_consistent",
        anti_vm::hypervisor_leaf_consistent(),
    );
    report("bt_flags", anti_vm::bt_flags());
    report("fprem_pc", anti_vm::fprem_pc());
    report("fsin_inf", anti_vm::fsin_inf());
    report("stack_overflow", anti_vm::stack_overflow());
    report("vex_three_operand", anti_vm::vex_three_operand());
    report("vminss_daz", anti_vm::vminss_daz());
    report("dmi_fingerprint", anti_vm::dmi_fingerprint());
    report("pci_virtual_device", anti_vm::pci_virtual_device());
    report("lse_signed_minmax", anti_vm::lse_signed_minmax());
    report("macos_hypervisor_present", anti_vm::hypervisor_present());
    report("cpuid_virtual_brand", anti_vm::cpuid_virtual_brand());
    report(
        "cpuid_identity_consistent",
        anti_vm::cpuid_identity_consistent(),
    );
    report(
        "x87_control_word_anomaly",
        anti_vm::x87_control_word_anomaly(),
    );
    report("arm64_dt_hypervisor", anti_vm::arm64_dt_hypervisor());
    report("sysfs_hypervisor_type", anti_vm::sysfs_hypervisor_type());
    report(
        "windows_acpi_hypervisor_vendor",
        anti_vm::windows_acpi_hypervisor_vendor(),
    );
}
