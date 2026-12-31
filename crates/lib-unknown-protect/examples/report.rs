// SPDX-License-Identifier: MPL-2.0
//! 分批依次执行并以对齐表格打印 `lib-unknown-protect` 中所有已启用探针的结果，
//! 包含单探针串行耗时统计与多线程并发一致性检查。
//!
//! 运行全部探针（性能计时请使用 release 构建）：
//!
//! ```text
//! cargo run --release -p lib-unknown-protect --example report --all-features
//! ```
//!
//! 人工跨环境对比建议使用 `REPORT_FORMAT=tsv`（输出不含耗时、便于 diff/保存），
//! 并可用 `REPORT_LABEL` 标记环境、`REPORT_FILTER` 过滤探针名子串；
//! `REPORT_THREADS=1` 可跳过并发校验，`nopause=1` 跳过退出等待。

#[cfg(any(
    feature = "protect-detect-dbg",
    feature = "protect-detect-sandbox",
    feature = "protect-detect-vm",
    feature = "protect-detect-hook"
))]
mod runner {
    use lib_unknown_opaque::verify;
    use std::io::Write;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Status {
        Pass,
        Risk,
        None,
        Error,
    }

    impl Status {
        pub const fn as_str(self) -> &'static str {
            match self {
                Status::Pass => "pass",
                Status::Risk => "risk",
                Status::None => "none",
                Status::Error => "error",
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Eval {
        pub status: Status,
        pub score: Option<u8>,
    }

    pub fn eval_token(token: Option<u64>) -> Eval {
        match token {
            None => Eval {
                status: Status::None,
                score: None,
            },
            Some(token) => match verify(token) {
                Ok((true, (_, score))) => Eval {
                    status: Status::Pass,
                    score: Some(score),
                },
                Ok((false, (_, score))) => Eval {
                    status: Status::Risk,
                    score: Some(score),
                },
                Err(_) => Eval {
                    status: Status::Error,
                    score: None,
                },
            },
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum ConcurrencyPolicy {
        /// 允许多线程并发调用并与串行基线比较。
        Concurrent,
        /// 仅允许串行调用（文档要求，例如 `ptrace_traceme`）。
        SerialOnly,
    }

    #[derive(Clone, Copy)]
    pub struct Probe {
        pub name: &'static str,
        pub run: fn() -> Eval,
        pub concurrency: ConcurrencyPolicy,
    }

    impl Probe {
        pub const fn new(name: &'static str, run: fn() -> Eval) -> Self {
            Self {
                name,
                run,
                concurrency: ConcurrencyPolicy::Concurrent,
            }
        }

        #[allow(unused)]
        pub const fn new_serial_only(name: &'static str, run: fn() -> Eval) -> Self {
            Self {
                name,
                run,
                concurrency: ConcurrencyPolicy::SerialOnly,
            }
        }
    }

    type ProbeDiff = (usize, usize, Status);
    type ThreadResult = (usize, Vec<ProbeDiff>);

    #[derive(Clone, Debug)]
    pub struct MismatchSample {
        pub thread_id: usize,
        pub round: usize,
        pub expected: Status,
        pub actual: Status,
    }

    #[derive(Clone, Debug)]
    pub enum ConcurrencyState {
        Consistent {
            total: usize,
        },
        Mismatch {
            failed: usize,
            total: usize,
            sample: MismatchSample,
        },
        Skipped {
            reason: &'static str,
        },
    }

    impl ConcurrencyState {
        fn label(&self) -> String {
            match self {
                ConcurrencyState::Consistent { total } => format!("ok ({total}/{total})"),
                ConcurrencyState::Mismatch { failed, total, .. } => {
                    format!("DIFF ({failed}/{total})")
                }
                ConcurrencyState::Skipped { reason } => format!("n/a ({reason})"),
            }
        }
    }

    pub struct ProbeRecord {
        pub name: &'static str,
        pub status: Status,
        pub score: Option<u8>,
        pub took: Duration,
        pub concurrency: ConcurrencyState,
    }

    #[derive(Default)]
    pub struct SuiteSummary {
        pub total_probes: usize,
        pub mismatches: usize,
        pub errors: usize,
        pub total_serial_time: Duration,
    }

    fn concurrency_config() -> (usize, usize) {
        let default_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let threads = std::env::var("REPORT_THREADS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default_threads);
        let rounds = std::env::var("REPORT_ROUNDS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(3);
        (threads, rounds)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum OutputFormat {
        Table,
        Tsv,
    }

    pub fn output_format() -> OutputFormat {
        match std::env::var("REPORT_FORMAT").ok().as_deref() {
            Some("tsv" | "TSV") => OutputFormat::Tsv,
            _ => OutputFormat::Table,
        }
    }

    fn single_line(value: &str) -> String {
        value
            .chars()
            .map(|ch| {
                if matches!(ch, '\n' | '\r' | '\t') {
                    ' '
                } else {
                    ch
                }
            })
            .collect()
    }

    fn probe_filter() -> Option<String> {
        std::env::var("REPORT_FILTER")
            .ok()
            .map(|value| single_line(&value))
            .filter(|value| !value.is_empty())
    }

    fn enabled_features() -> String {
        let mut features = Vec::new();
        if cfg!(feature = "protect-detect-dbg") {
            features.push("protect-detect-dbg");
        }
        if cfg!(feature = "protect-detect-sandbox") {
            features.push("protect-detect-sandbox");
        }
        if cfg!(feature = "protect-detect-vm") {
            features.push("protect-detect-vm");
        }
        if cfg!(feature = "protect-detect-hook") {
            features.push("protect-detect-hook");
        }
        features.join(",")
    }

    pub fn print_header() {
        let format = output_format();
        let label = std::env::var("REPORT_LABEL")
            .ok()
            .map(|value| single_line(&value))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "unlabeled".to_string());
        let (threads, rounds) = concurrency_config();
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let ptr = usize::BITS;
        let features = enabled_features();
        let filter = probe_filter();

        match format {
            OutputFormat::Tsv => {
                println!("# report-schema=2");
                println!("# label={label}");
                println!("# os={os} arch={arch} ptr={ptr} profile={profile}");
                println!("# features={features}");
                println!("# threads={threads} rounds={rounds}");
                if let Some(filter) = &filter {
                    println!("# filter={filter}");
                }
                println!(
                    "# status: pass=no risk detected | risk=risk detected or truncated | none=undecidable (not pass) | error=tampered token"
                );
                println!(
                    "# score: risk confidence in 1..=255; meaningful only when status=risk; '-' for none/error"
                );
                println!("probe\tstatus\tscore\tconcurrency");
            }
            OutputFormat::Table => {
                println!("== environment ==");
                println!("label: {label}");
                println!("target: {os} / {arch} / {ptr}-bit");
                println!("profile: {profile}");
                println!("features: {features}");
                println!("threads: {threads}, rounds: {rounds}");
                if let Some(filter) = &filter {
                    println!("filter: {filter}");
                }
                println!();
            }
        }
    }

    pub fn format_duration(d: Duration) -> String {
        let ns = d.as_nanos();
        if ns < 1_000 {
            format!("{ns}ns")
        } else if ns < 1_000_000 {
            format!("{:.1}us", ns as f64 / 1_000.0)
        } else if ns < 1_000_000_000 {
            format!("{:.2}ms", ns as f64 / 1_000_000.0)
        } else {
            format!("{:.2}s", d.as_secs_f64())
        }
    }

    pub fn flush_stdout() {
        let _ = std::io::stdout().flush();
    }

    pub fn run_and_print(title: &str, probes: &[Probe], global: &mut SuiteSummary) {
        let filter = probe_filter();
        let probes: Vec<Probe> = probes
            .iter()
            .copied()
            .filter(|probe| {
                filter
                    .as_deref()
                    .is_none_or(|needle| probe.name.contains(needle))
            })
            .collect();
        let probes = probes.as_slice();
        if probes.is_empty() {
            return;
        }

        // 第一阶段：串行执行全部探针，记录基线状态与单探针耗时
        let mut serial_results = Vec::with_capacity(probes.len());
        let serial_start = Instant::now();
        for probe in probes {
            let t0 = Instant::now();
            let eval = (probe.run)();
            let took = t0.elapsed();
            serial_results.push((eval, took));
        }
        let serial_total = serial_start.elapsed();

        // 第二阶段：多线程并发执行可并发且基线可判定的探针，校验结果是否与首次串行基线一致
        let (threads, rounds) = concurrency_config();
        let baselines: Vec<Status> = serial_results.iter().map(|(eval, _)| eval.status).collect();
        let mut skipped_reasons: Vec<Option<&'static str>> = vec![None; probes.len()];
        for (idx, probe) in probes.iter().enumerate() {
            if probe.concurrency == ConcurrencyPolicy::SerialOnly {
                skipped_reasons[idx] = Some("serial only");
            } else if baselines[idx] == Status::None {
                skipped_reasons[idx] = Some("baseline none");
            } else if threads < 2 {
                skipped_reasons[idx] = Some("threads < 2");
            }
        }
        let active_indices: Vec<usize> = (0..probes.len())
            .filter(|&idx| skipped_reasons[idx].is_none())
            .collect();

        let mut worker_panics = 0usize;
        let mut failed_counts = vec![0usize; probes.len()];
        let mut first_samples: Vec<Option<MismatchSample>> = vec![None; probes.len()];
        if !active_indices.is_empty() {
            let barrier = Barrier::new(threads);
            let thread_results: Vec<ThreadResult> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..threads)
                    .map(|tid| {
                        let barrier = &barrier;
                        let baselines = &baselines;
                        let active_indices = &active_indices;
                        s.spawn(move || {
                            let mut diffs = Vec::new();
                            barrier.wait();
                            let len = active_indices.len();
                            for round in 0..rounds {
                                // 按线程 ID 错位轮转，既测试单探针并发也测试跨探针交叉并发
                                for step in 0..len {
                                    let idx = active_indices[(step + tid) % len];
                                    let actual = (probes[idx].run)().status;
                                    if actual != baselines[idx] {
                                        diffs.push((idx, round, actual));
                                    }
                                }
                            }
                            (tid, diffs)
                        })
                    })
                    .collect();

                handles
                    .into_iter()
                    .enumerate()
                    .map(|(tid, handle)| match handle.join() {
                        Ok(result) => result,
                        Err(_) => {
                            worker_panics += 1;
                            (tid, Vec::new())
                        }
                    })
                    .collect()
            });

            for (tid, diffs) in thread_results {
                for (idx, round, actual) in diffs {
                    failed_counts[idx] += 1;
                    if first_samples[idx].is_none() {
                        first_samples[idx] = Some(MismatchSample {
                            thread_id: tid,
                            round,
                            expected: baselines[idx],
                            actual,
                        });
                    }
                }
            }
        }

        let checks_per_probe = threads * rounds;
        let records: Vec<ProbeRecord> = probes
            .iter()
            .zip(serial_results)
            .enumerate()
            .map(|(idx, (probe, (eval, took)))| {
                let concurrency = if let Some(reason) = skipped_reasons[idx] {
                    ConcurrencyState::Skipped { reason }
                } else {
                    match first_samples[idx].take() {
                        None => ConcurrencyState::Consistent {
                            total: checks_per_probe,
                        },
                        Some(sample) => ConcurrencyState::Mismatch {
                            failed: failed_counts[idx],
                            total: checks_per_probe,
                            sample,
                        },
                    }
                };
                ProbeRecord {
                    name: probe.name,
                    status: eval.status,
                    score: eval.score,
                    took,
                    concurrency,
                }
            })
            .collect();

        print_table(
            title,
            &records,
            serial_total,
            threads,
            rounds,
            worker_panics,
            global,
        );
        flush_stdout();
    }

    #[allow(clippy::too_many_arguments)]
    fn print_table(
        title: &str,
        records: &[ProbeRecord],
        serial_total: Duration,
        threads: usize,
        rounds: usize,
        worker_panics: usize,
        global: &mut SuiteSummary,
    ) {
        const H_PROBE: &str = "probe";
        const H_STATUS: &str = "status";
        const H_SCORE: &str = "score";
        const H_TOOK: &str = "took";
        const H_CONC: &str = "concurrency";

        let rows: Vec<(&'static str, &'static str, String, String, String)> = records
            .iter()
            .map(|r| {
                (
                    r.name,
                    r.status.as_str(),
                    r.score
                        .map(|score| score.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    format_duration(r.took),
                    r.concurrency.label(),
                )
            })
            .collect();

        let w_probe = rows
            .iter()
            .map(|r| r.0.len())
            .max()
            .unwrap_or(0)
            .max(H_PROBE.len());
        let w_status = rows
            .iter()
            .map(|r| r.1.len())
            .max()
            .unwrap_or(0)
            .max(H_STATUS.len());
        let w_score = rows
            .iter()
            .map(|r| r.2.len())
            .max()
            .unwrap_or(0)
            .max(H_SCORE.len());
        let w_took = rows
            .iter()
            .map(|r| r.3.len())
            .max()
            .unwrap_or(0)
            .max(H_TOOK.len());
        let w_conc = rows
            .iter()
            .map(|r| r.4.len())
            .max()
            .unwrap_or(0)
            .max(H_CONC.len());

        let border = |left: &str, middle: &str, right: &str| {
            println!(
                "{left}{}{middle}{}{middle}{}{middle}{}{middle}{}{right}",
                "─".repeat(w_probe + 2),
                "─".repeat(w_status + 2),
                "─".repeat(w_score + 2),
                "─".repeat(w_took + 2),
                "─".repeat(w_conc + 2),
            );
        };

        let format = output_format();
        match format {
            OutputFormat::Table => {
                println!("== {title} ==");
                border("┌", "┬", "┐");
                println!(
                    "│ {H_PROBE:<w_probe$} │ {H_STATUS:<w_status$} │ {H_SCORE:>w_score$} │ {H_TOOK:>w_took$} │ {H_CONC:<w_conc$} │"
                );
                border("├", "┼", "┤");
                for (name, status, score, took, conc) in &rows {
                    println!(
                        "│ {name:<w_probe$} │ {status:<w_status$} │ {score:>w_score$} │ {took:>w_took$} │ {conc:<w_conc$} │"
                    );
                }
                border("└", "┴", "┘");
            }
            OutputFormat::Tsv => {
                for (name, status, score, _, conc) in &rows {
                    println!("{name}\t{status}\t{score}\t{conc}");
                }
            }
        }

        let (mut pass, mut risk, mut none, mut error, mut mismatch) = (0, 0, 0, 0, 0);
        let mut checked_any = false;
        let mut skipped_any = false;
        for r in records {
            match r.status {
                Status::Pass => pass += 1,
                Status::Risk => risk += 1,
                Status::None => none += 1,
                Status::Error => error += 1,
            }
            match r.concurrency {
                ConcurrencyState::Mismatch { .. } => mismatch += 1,
                ConcurrencyState::Consistent { .. } => checked_any = true,
                ConcurrencyState::Skipped { .. } => skipped_any = true,
            }
        }

        let total_errors = error + worker_panics;
        global.total_probes += records.len();
        global.mismatches += mismatch;
        global.errors += total_errors;
        global.total_serial_time += serial_total;

        let conc_summary = if mismatch > 0 {
            format!("{mismatch} MISMATCH")
        } else if checked_any {
            if skipped_any {
                "ok (some n/a)".to_string()
            } else {
                "ok".to_string()
            }
        } else {
            "n/a".to_string()
        };
        match format {
            OutputFormat::Table => {
                println!(
                    "summary: {} probes | pass={pass} risk={risk} none={none} error={total_errors} | serial={} | concurrency({threads}t x {rounds}r): {conc_summary}",
                    records.len(),
                    format_duration(serial_total),
                );
                if worker_panics > 0 {
                    println!("  [!] concurrency worker panicked: {worker_panics}");
                }

                for r in records {
                    if let ConcurrencyState::Mismatch { sample, .. } = &r.concurrency {
                        println!(
                            "  [!] {}: baseline={}, thread#{} round#{} got={}",
                            r.name,
                            sample.expected.as_str(),
                            sample.thread_id,
                            sample.round,
                            sample.actual.as_str()
                        );
                    }
                }
            }
            OutputFormat::Tsv => {
                println!(
                    "# summary: probes={} pass={pass} risk={risk} none={none} error={total_errors} concurrency={conc_summary}",
                    records.len(),
                );
                if worker_panics > 0 {
                    println!("# worker-panics={worker_panics}");
                }
                for r in records {
                    if let ConcurrencyState::Mismatch { sample, .. } = &r.concurrency {
                        println!(
                            "# mismatch: {} baseline={} thread#{} round#{} got={}",
                            r.name,
                            sample.expected.as_str(),
                            sample.thread_id,
                            sample.round,
                            sample.actual.as_str()
                        );
                    }
                }
            }
        }
        if format == OutputFormat::Table {
            println!();
        }
    }
}

#[cfg(feature = "protect-detect-dbg")]
fn report_dbg(global: &mut runner::SuiteSummary) {
    use lib_unknown_protect::detect::dbg;
    use runner::{Probe, eval_token};

    let mut probes = Vec::new();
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
    probes.push(Probe::new("detect.dbg.env", || eval_token(dbg::env())));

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
        probes.push(Probe::new("detect.dbg.tracer_pid", || {
            eval_token(dbg::tracer_pid())
        }));
        probes.push(Probe::new("detect.dbg.wchan", || eval_token(dbg::wchan())));
        probes.push(Probe::new("detect.dbg.suspicious_dylibs", || {
            eval_token(dbg::suspicious_dylibs())
        }));
        // 探针要求进程处于单线程阶段（文档契约），并发阶段显示 n/a。
        probes.push(Probe::new_serial_only("detect.dbg.ptrace_traceme", || {
            eval_token(dbg::ptrace_traceme())
        }));
    }

    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        probes.push(Probe::new("detect.dbg.sysctl_ptrace", || {
            eval_token(dbg::sysctl_ptrace())
        }));
        probes.push(Probe::new("detect.dbg.suspicious_dylibs", || {
            eval_token(dbg::suspicious_dylibs())
        }));
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        probes.push(Probe::new("detect.dbg.is_debugger_present", || {
            eval_token(dbg::is_debugger_present())
        }));
        probes.push(Probe::new("detect.dbg.remote_debugger_present", || {
            eval_token(dbg::remote_debugger_present())
        }));
        probes.push(Probe::new("detect.dbg.debug_port", || {
            eval_token(dbg::debug_port())
        }));
        probes.push(Probe::new("detect.dbg.debug_object", || {
            eval_token(dbg::debug_object())
        }));
        probes.push(Probe::new("detect.dbg.debug_flags", || {
            eval_token(dbg::debug_flags())
        }));
        probes.push(Probe::new("detect.dbg.peb_being_debugged", || {
            eval_token(dbg::peb_being_debugged())
        }));
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        probes.push(Probe::new("detect.dbg.peb_nt_global_flag", || {
            eval_token(dbg::peb_nt_global_flag())
        }));
        #[cfg(target_arch = "x86_64")]
        probes.push(Probe::new("detect.dbg.hardware_breakpoints", || {
            eval_token(dbg::hardware_breakpoints())
        }));
    }

    runner::run_and_print("detect::dbg", &probes, global);
}

#[cfg(all(
    feature = "protect-detect-sandbox",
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
fn report_sandbox(global: &mut runner::SuiteSummary) {
    use lib_unknown_protect::detect::sandbox;
    use runner::{Probe, eval_token};

    let probes = [
        Probe::new("detect.sandbox.clock_drift", || {
            eval_token(sandbox::clock_drift())
        }),
        Probe::new("detect.sandbox.env_identity_mismatch", || {
            eval_token(sandbox::env_identity_mismatch())
        }),
    ];
    runner::run_and_print("detect::sandbox", &probes, global);
}

#[cfg(feature = "protect-detect-vm")]
fn report_vm(global: &mut runner::SuiteSummary) {
    use lib_unknown_protect::detect::vm;
    use runner::{Probe, eval_token};

    let mut probes = Vec::new();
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
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            windows,
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))]
    probes.push(Probe::new("detect.vm.env_fingerprint", || {
        eval_token(vm::env_fingerprint())
    }));
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        probes.push(Probe::new("detect.vm.hypervisor_signature", || {
            eval_token(vm::hypervisor_signature())
        }));
        probes.push(Probe::new("detect.vm.hypervisor_leaf_consistent", || {
            eval_token(vm::hypervisor_leaf_consistent())
        }));
        probes.push(Probe::new("detect.vm.cpuid_vbox_hypervisor", || {
            eval_token(vm::cpuid_vbox_hypervisor())
        }));
        probes.push(Probe::new("detect.vm.cpuid_virtual_brand", || {
            eval_token(vm::cpuid_virtual_brand())
        }));
        probes.push(Probe::new("detect.vm.cpuid_identity_consistent", || {
            eval_token(vm::cpuid_identity_consistent())
        }));
    }
    #[cfg(target_arch = "x86_64")]
    {
        probes.push(Probe::new("detect.vm.bt_flags", || {
            eval_token(vm::bt_flags())
        }));
        probes.push(Probe::new("detect.vm.fprem_pc", || {
            eval_token(vm::fprem_pc())
        }));
        probes.push(Probe::new("detect.vm.fsin_inf", || {
            eval_token(vm::fsin_inf())
        }));
        probes.push(Probe::new("detect.vm.stack_overflow", || {
            eval_token(vm::stack_overflow())
        }));
        probes.push(Probe::new("detect.vm.x87_control_word_anomaly", || {
            eval_token(vm::x87_control_word_anomaly())
        }));
        probes.push(Probe::new("detect.vm.vex_three_operand", || {
            eval_token(vm::vex_three_operand())
        }));
        probes.push(Probe::new("detect.vm.vminss_daz", || {
            eval_token(vm::vminss_daz())
        }));
    }
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    probes.push(Probe::new("detect.vm.lse_signed_minmax", || {
        eval_token(vm::lse_signed_minmax())
    }));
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
        probes.push(Probe::new("detect.vm.dmi_fingerprint", || {
            eval_token(vm::dmi_fingerprint())
        }));
        probes.push(Probe::new("detect.vm.pci_virtual_device", || {
            eval_token(vm::pci_virtual_device())
        }));
    }
    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        probes.push(Probe::new("detect.vm.windows_scsi_vbox_device", || {
            eval_token(vm::windows_scsi_vbox_device())
        }));
        probes.push(Probe::new("detect.vm.windows_vbox_usb_device", || {
            eval_token(vm::windows_vbox_usb_device())
        }));
        probes.push(Probe::new("detect.vm.windows_storage_vbox_ident", || {
            eval_token(vm::windows_storage_vbox_ident())
        }));
        probes.push(Probe::new(
            "detect.vm.windows_acpi_hypervisor_vendor",
            || eval_token(vm::windows_acpi_hypervisor_vendor()),
        ));
        probes.push(Probe::new("detect.vm.windows_acpi_oem_fingerprint", || {
            eval_token(vm::windows_acpi_oem_fingerprint())
        }));
        probes.push(Probe::new(
            "detect.vm.windows_guest_additions_registry",
            || eval_token(vm::windows_guest_additions_registry()),
        ));
        probes.push(Probe::new(
            "detect.vm.windows_guest_additions_files",
            || eval_token(vm::windows_guest_additions_files()),
        ));
        probes.push(Probe::new("detect.vm.windows_mac_oui_virtualbox", || {
            eval_token(vm::windows_mac_oui_virtualbox())
        }));
        probes.push(Probe::new("detect.vm.windows_vbox_shared_folder", || {
            eval_token(vm::windows_vbox_shared_folder())
        }));
        probes.push(Probe::new("detect.vm.windows_vbox_ga_iso_label", || {
            eval_token(vm::windows_vbox_ga_iso_label())
        }));
        probes.push(Probe::new("detect.vm.wine_signature", || {
            eval_token(vm::wine_signature())
        }));
        probes.push(Probe::new("detect.vm.wmf.check", || {
            eval_token(vm::wmf::check())
        }));
    }
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    probes.push(Probe::new("detect.vm.arm64_dt_hypervisor", || {
        eval_token(vm::arm64_dt_hypervisor())
    }));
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
    probes.push(Probe::new("detect.vm.sysfs_hypervisor_type", || {
        eval_token(vm::sysfs_hypervisor_type())
    }));
    #[cfg(target_os = "macos")]
    probes.push(Probe::new("detect.vm.hypervisor_present", || {
        eval_token(vm::hypervisor_present())
    }));

    runner::run_and_print("detect::vm", &probes, global);
}

#[cfg(feature = "protect-detect-hook")]
fn report_hook(global: &mut runner::SuiteSummary) {
    use lib_unknown_protect::detect::hook;
    use runner::{Probe, eval_token};

    let mut probes = Vec::new();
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
        probes.push(Probe::new("detect.hook.unix.maps", || {
            eval_token(hook::unix::maps::maps())
        }));
        probes.push(Probe::new("detect.hook.unix.maps_suspicious", || {
            eval_token(hook::unix::maps::maps_suspicious())
        }));
        probes.push(Probe::new("detect.hook.unix.anonymous_rwx", || {
            eval_token(hook::unix::maps::anonymous_rwx())
        }));
        probes.push(Probe::new("detect.hook.unix.unexpected_libs", || {
            eval_token(hook::unix::maps::unexpected_libs())
        }));
        probes.push(Probe::new("detect.hook.unix.fd", || {
            eval_token(hook::unix::fd::fd())
        }));
        probes.push(Probe::new("detect.hook.linux.prologue_self", || {
            eval_token(hook::linux::integrity::prologue_self())
        }));
        probes.push(Probe::new("detect.hook.linux.prologue_libs", || {
            eval_token(hook::linux::integrity::prologue_libs())
        }));
        probes.push(Probe::new("detect.hook.linux.text_integrity", || {
            eval_token(hook::linux::integrity::text_integrity())
        }));
        probes.push(Probe::new("detect.hook.linux.page_private", || {
            eval_token(hook::linux::smaps::page_private())
        }));
        probes.push(Probe::new("detect.hook.linux.got", || {
            eval_token(hook::linux::got::got())
        }));
        probes.push(Probe::new("detect.hook.android.named_pages", || {
            eval_token(hook::android::named_pages())
        }));
        probes.push(Probe::new("detect.hook.android.maps_features", || {
            eval_token(hook::android::maps_features())
        }));
        probes.push(Probe::new("detect.hook.android.plt_got", || {
            eval_token(hook::android::plt_got())
        }));
        probes.push(Probe::new("detect.hook.android.plt_got_all_ns", || {
            eval_token(hook::android::plt_got_with_policy(
                hook::android::NamespacePolicy::All,
            ))
        }));
    }

    #[cfg(all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        probes.push(Probe::new("detect.hook.macos.text_permissions", || {
            eval_token(hook::macos::text_permissions())
        }));
        probes.push(Probe::new("detect.hook.macos.dyld_images", || {
            eval_token(hook::macos::dyld_images())
        }));
        probes.push(Probe::new("detect.hook.macos.csops_status", || {
            eval_token(hook::macos::csops_status())
        }));
    }

    #[cfg(all(
        windows,
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
    ))]
    {
        probes.push(Probe::new("detect.hook.windows.ntdll_stubs", || {
            eval_token(hook::windows::exports::ntdll_stubs())
        }));
        probes.push(Probe::new("detect.hook.windows.export_prologue", || {
            eval_token(hook::windows::exports::export_prologue())
        }));
        probes.push(Probe::new("detect.hook.windows.dbg_api_integrity", || {
            eval_token(hook::windows::exports::dbg_api_integrity())
        }));
        probes.push(Probe::new("detect.hook.windows.eat", || {
            eval_token(hook::windows::tables::eat())
        }));
        probes.push(Probe::new("detect.hook.windows.iat", || {
            eval_token(hook::windows::tables::iat())
        }));
        probes.push(Probe::new("detect.hook.windows.private_exec_pages", || {
            eval_token(hook::windows::memory::private_exec_pages())
        }));
        probes.push(Probe::new("detect.hook.windows.text_integrity", || {
            eval_token(hook::windows::memory::text_integrity())
        }));
    }

    // 必须在 reset_baseline() 之前完成包含并发校验在内的全部执行
    runner::run_and_print("detect::hook", &probes, global);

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
    let _ = hook::unix::maps::reset_baseline();
}

fn main() {
    #[cfg(any(
        feature = "protect-detect-dbg",
        feature = "protect-detect-sandbox",
        feature = "protect-detect-vm",
        feature = "protect-detect-hook"
    ))]
    {
        runner::print_header();
        let mut global = runner::SuiteSummary::default();
        #[cfg(debug_assertions)]
        if runner::output_format() == runner::OutputFormat::Table {
            println!("[info] report 以 debug 配置运行；性能计时请使用 --release");
        }

        #[cfg(feature = "protect-detect-dbg")]
        report_dbg(&mut global);
        #[cfg(all(
            feature = "protect-detect-sandbox",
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
        report_sandbox(&mut global);
        #[cfg(feature = "protect-detect-vm")]
        report_vm(&mut global);
        #[cfg(feature = "protect-detect-hook")]
        report_hook(&mut global);

        match runner::output_format() {
            runner::OutputFormat::Table => println!(
                "== total == probes={} errors={} concurrency_mismatches={} serial_time={}",
                global.total_probes,
                global.errors,
                global.mismatches,
                runner::format_duration(global.total_serial_time),
            ),
            runner::OutputFormat::Tsv => println!(
                "# total: probes={} errors={} concurrency_mismatches={}",
                global.total_probes, global.errors, global.mismatches,
            ),
        }
        runner::flush_stdout();

        if global.mismatches > 0 {
            std::process::exit(1);
        }

        if std::env::var("nopause").is_err()
            && runner::output_format() == runner::OutputFormat::Table
        {
            println!("Press the Enter key to exit");
            let _ = std::io::stdin().read_line(&mut String::new());
        }
    }
}
