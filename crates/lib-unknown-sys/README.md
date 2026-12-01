# lib-unknown-sys

> **Raw syscalls and dynamic symbol resolution for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-sys?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-sys)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-sys?logo=docs.rs)](https://docs.rs/lib-unknown-sys)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-sys)](#开源协议-license)

---

`lib-unknown-sys` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 提供零 `libc` 依赖的裸系统调用封装与跨平台动态符号解析接口（在门面启用 `"sys"` 系列 feature 时经 `lib_unknown::sys` 导出）。

提供多架构内联汇编 `syscall0`–`syscall6`、Linux/Android/macOS 系统调用号与标志位常量、Unix 高层 `errno` 映射调用（`unix::syscall`），以及统一导出到 crate 根的 `Library` / `resolve` 动态符号解析（Unix `dlopen`/`dlsym`，Windows `GetModuleHandleA`/`LoadLibraryA`/`GetProcAddress`）。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-sys = { version = "0.6", features = ["sys"] }
```

基本用法（以 Linux 下调用 `sys_getpid` 为例，需启用 `"sys-unix"` 与 `"sys-syscall"`）：

```rust
#[cfg(all(feature = "sys-unix", feature = "sys-syscall", target_os = "linux"))]
fn main() {
    use lib_unknown_sys::unix::syscall::sys_getpid;

    let pid = sys_getpid();
    assert!(pid > 0);
}

#[cfg(not(all(feature = "sys-unix", feature = "sys-syscall", target_os = "linux")))]
fn main() {}
```

## 核心模块与接口

| 模块 / 导出项         | Feature / 平台要求      | 职责说明                                                                                                                                          |
|:----------------------|:------------------------|:--------------------------------------------------------------------------------------------------------------------------------------------------|
| `syscall`             | `sys-syscall`           | 裸内联汇编 `syscall0`–`syscall6`；Linux/Android/macOS 下含 `constants`、`flags`、`ptrace_req`                                                     |
| `unix`                | `sys-unix`（Unix）      | `dlopen`/`dlsym` 动态解析（`Library` / `resolve`）；同时启用 `sys-syscall` 时提供 `unix::syscall` 高层封装（`fs`、`mm`、`net`、`proc`、`errors`） |
| `win`                 | `sys-win`（Windows）    | `GetModuleHandleA`/`LoadLibraryA`/`GetProcAddress` 动态符号解析（非 Windows 目标在 `docs.rs` 下提供文档占位）                                     |
| `Library` / `resolve` | `sys-unix` 或 `sys-win` | 根路径跨平台统一入口；符号与库名接受任何实现 `AsRef<core::ffi::CStr>` 的类型                                                                      |

## 特性标志 (Feature Flags)

| Feature        | 默认启用 | 说明                                                                  |
|:---------------|:--------:|:----------------------------------------------------------------------|
| `sys`          |    ❌    | 聚合启用 `sys-syscall`、`sys-unix` 与 `sys-win`                       |
| `sys-syscall`  |    ❌    | 启用裸系统调用 `syscall0`–`syscall6` 与调用号/标志常量                |
| `sys-unix`     |    ❌    | 启用 Unix 动态符号解析（与 `sys-syscall` 联用时启用 `unix::syscall`） |
| `sys-win`      |    ❌    | 启用 Windows DLL 动态符号解析                                         |
| `reproducible` |    ❌    | 固定内部 `#[poly]` 编译期多态决策                                     |

## 平台与环境支持

- **MSRV**：`1.92`（Edition 2024）。
- **`no_std`**：默认完全支持 `#![no_std]`，不链接 `libc`（注：`unix` 与 `win` 的动态解析在运行时向当前进程已挂载的系统加载器符号解析）。
- **支持 `sys-syscall` 目标**：
  - Linux / Android：`x86_64`、`x86`、`aarch64`、`riscv64`、`loongarch64`
  - macOS：`x86_64`、`aarch64`
  - Windows：`x86_64`、`x86`、`aarch64`（NT SSN 随系统版本变化，不提供静态常量表）

## 安全性边界

- `syscall0`–`syscall6` 为 `unsafe fn`：假定调用方已校验系统调用号、参数类型、指针有效性与内存生命周期；

## 开源协议 (License)

本项目基于 [MPL-2.0](./LICENSE) 协议开源。
