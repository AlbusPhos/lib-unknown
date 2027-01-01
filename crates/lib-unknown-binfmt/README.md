# lib-unknown-binfmt

> **Safe `no_std` executable binary format parsers for lib-unknown.**

[![Crates.io](https://img.shields.io/crates/v/lib-unknown-binfmt?logo=rust&logoColor=white)](https://crates.io/crates/lib-unknown-binfmt)
[![Docs.rs](https://img.shields.io/docsrs/lib-unknown-binfmt?logo=docs.rs)](https://docs.rs/lib-unknown-binfmt)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](#平台与环境支持)
[![License](https://img.shields.io/crates/l/lib-unknown-binfmt)](./LICENSE)

---

`lib-unknown-binfmt` 为 [`lib-unknown`](https://crates.io/crates/lib-unknown) 的 `lib-unknown-sys` 与 `lib-unknown-protect` 提供统一的 ELF / PE / Mach-O 只读解析原语，避免各模块重复维护布局偏移与边界检查。

## 快速开始

添加依赖：

```toml
[dependencies]
lib-unknown-binfmt = "0.10"
```

基本用法（无效/截断输入安全返回 `None`）：

```rust
#[cfg(feature = "binfmt-elf")]
fn main() {
    use lib_unknown_binfmt::SliceReader;
    use lib_unknown_binfmt::elf::view::ElfFile;

    let bytes = [0u8; 16];
    let reader = SliceReader::new(&bytes);
    assert!(ElfFile::parse(reader.as_slice()).is_none());
}

#[cfg(not(feature = "binfmt-elf"))]
fn main() {}
```

## 核心模块与导出

| 模块 / 导出项 | Feature 要求 | 职责说明 |
|:--------------|:-------------|:---------|
| `elf` | `binfmt-elf` | ELF32/ELF64 小端解析：`view` 零拷贝视图（`ElfFile` 等）、`file` 拥有型解析、`memory` 运行时内存镜像与符号查找 |
| `pe` | `binfmt-pe` | PE32/PE32+ 解析：`view` / `file` / `memory`（头、节、导出、导入与重定位） |
| `macho` | `binfmt-macho` | Mach-O 64 位小端解析：`view` / `file` / `memory`（头、load command、Export Trie） |
| `Arch` / `Bitness` / `Endian` | 始终 | 架构、位宽与字节序枚举 |
| `ParseError` / `Result` | 始终 | 解析错误与结果别名 |
| `ReadAt` / `SliceReader` | 始终 | 有界只读字节源抽象、连续切片零拷贝适配与安全整数读取辅助 |

## 核心约定

- 所有解析器只操作调用方提供的字节视图或安全 `ReadAt` 抽象，不执行系统调用、不直接解引用裸指针；连续字节源通过 `ReadAt::as_slice` / `slice_at`（以及 `RvaReader::slice_rva`）提供零拷贝快速路径，其余源走有界拷贝回退。
- 默认 `no_std` 且零分配：文件字节借用视图（`ElfFile` / `PeFile` / `MachOFile`）与运行时内存解析器始终可用，不分配堆内存、不复制原始字节；启用 `alloc` 仅额外提供拥有型镜像/索引快照辅助接口。
- 截断、越界、畸形表项与超限输入返回错误或 `None`，不 panic，不把失败伪装为通过。
- 每个解析器都设置条目、名称长度与表字节预算，并拒绝未受限的展开。
- 格式边界：ELF32/ELF64 小端、PE32/PE32+、Mach-O 64 位小端；其它变体返回 `None`（不支持）。

## 特性标志

| Feature | 默认启用 | 说明 |
|:--|:--:|:--|
| `binfmt` | ✅ | 聚合启用全部二进制格式 |
| `binfmt-elf` | ✅（经 `binfmt`） | ELF32/ELF64 小端解析与运行时内存符号解析 |
| `binfmt-pe` | ✅（经 `binfmt`） | PE32/PE32+ 头、导出、导入与重定位解析 |
| `binfmt-macho` | ✅（经 `binfmt`） | Mach-O 64 位小端、load command、导出 Trie 解析 |
| `alloc` | ❌ | 拥有型镜像与集合快照辅助接口（可选；无 `alloc` 时借用视图/内存解析仍完整可用） |

## 平台与环境支持

- **MSRV**：1.92（Edition 2024）。
- 解析器与宿主平台无关，可在任意目标上编译；内存地址适配由 `lib-unknown-sys` / `lib-unknown-protect` 的调用方提供。

## 安全性边界

- 所有解析器只读访问调用方提供的字节视图或 `ReadAt` 源，不执行系统调用、不直接解引用裸指针；
- 截断、越界、畸形表项与超限输入返回错误或 `None`，不 panic；每个解析器限制条目数量、名称长度与表字节预算；
- 解析结果是输入字节的只读描述，不保证输入内容可信；调用方需按真实 ABI 与业务语义校验解析结果。

## 开源协议 (License)

MPL-2.0，详见仓库根目录 [LICENSE](./LICENSE)。
