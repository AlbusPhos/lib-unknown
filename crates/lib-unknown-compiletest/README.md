# lib-unknown-compiletest

> **Dynamic compile-and-run test runner for lib-unknown development.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-compiletest?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-compiletest)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-compiletest?logo=docs.rs)](https://docs.rs/lib-unknown-compiletest)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-compiletest)](#开源协议-license)

---

`lib-unknown-compiletest` 是 [`lib-unknown`](https://crates.io/crates/lib-unknown) 的开发期动态编译测试运行器（在门面启用 `"compiletest"` feature 时经 `lib_unknown::compiletest` 导出）。

它能够将 Rust 代码片段生成临时 Cargo 工程、按批或单任务编译运行并捕获 `stdout` / `stderr` / 退出码与编译运行耗时，支持任务级超时强杀进程树与编译缓存复用；批量任务按顺序串行执行。

## 快速开始

添加开发依赖：

```toml
[dev-dependencies]
lib-unknown-compiletest = "0.10"
```

基本用法（标记为 `no_run` 以避免在 `cargo test --doc` 中递归拉起 `cargo` 子进程）：

```rust ,no_run
use lib_unknown_compiletest::{BatchRunner, Task};

fn main() {
    let task = Task::new("hello", r#"fn main() { println!("hi"); }"#);
    let results = BatchRunner::new().run([task]);
    assert_eq!(results.len(), 1);
    assert!(results[0].1.ok);
}
```

## 核心接口

| 导出项 | 职责说明 |
|:-------|:---------|
| `Task` | 描述单个待测代码片段任务（标签、源码、依赖、环境变量、Cargo 配置与 release 开关；超时由 `Runner` / `BatchRunner` 配置） |
| `BatchRunner` | 批量任务执行器，按顺序串行执行任务，支持共享或独立临时工程与 `on_result` 回调（返回 `ControlFlow<()>` 可提前终止批次） |
| `Runner` | 底层单任务/持久工作区运行器与工程生成控制；默认 `Drop` 仅释放心跳锁并保留临时工程，调用 `auto_cleanup(true)` 后才会在 `Drop` 时自动删除临时工程目录 |
| `ResultCallback` | `on_result` 与批量入口使用的回调类型别名，返回 `ControlFlow<()>` 控制是否提前结束批次 |
| `RunnerResult` | 包含 `stdout`、`stderr`、`exit_code`、`build_duration`、`run_duration`、`ok` 与 `system_err` 的执行结果 |
| `run` / `run_batch` / `run_batch_use_cache` | 快捷单次运行、批量运行与缓存复用运行入口 |
| `TestLock` | 以心跳文件标记运行中的临时工程，供 `clear_project` 识别并清理超时/僵尸工程（不提供跨线程互斥语义） |
| `clear_project` | 按超时阈值清理 `target/dyn_tests` 下的历史临时工程目录 |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **运行环境**：**仅支持 `std` 环境与开发期测试**，不可用于 `no_std` 运行时目标；需要本地宿主机已安装可用 `cargo` 工具链。
- **进程树清理**：Unix 下通过 `kill(-pgid, 9)` 终止整个进程组，Windows 下调用 `taskkill /F /T /PID`。

## 安全性边界

- 本 crate 会向本地磁盘（`target/dyn_tests`）写入临时 Rust 工程并执行 `cargo build` / 运行生成的可执行文件，仅面向受信任的本地测试片段，不可用于直接编译运行不可信外部输入。

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
