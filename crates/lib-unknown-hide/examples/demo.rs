// SPDX-License-Identifier: MPL-2.0

//! 演示 `xref_str!` / `xref_array!` 的静态单切片 xref 阻断用法。

use lib_unknown_hide::{xref_array, xref_str};

fn main() {
    // .rodata:00000000000067E0 xmmword_67E0    xmmword 6A338C120EAE7D11149EC984F31482D6h
    // .rodata:00000000000067E0                                         ; DATA XREF: `std[c48635be1e3e3079]::panicking::payload_as_str`+4C↓r
    // .rodata:00000000000067E0                                         ; `<alloc[cdc26ce5ca339f6b]::string::String as core[699fcedc7b8198c5]::any::Any>::type_id`+3↓r
    // .rodata:00000000000067F0                 db  68h ; h
    // .rodata:00000000000067F1                 db  69h ; i
    // .rodata:00000000000067F2                 db  64h ; d
    // .rodata:00000000000067F3                 db  64h ; d
    // .rodata:00000000000067F4                 db  65h ; e
    // .rodata:00000000000067F5                 db  6Eh ; n
    // .rodata:00000000000067F6                 db  20h
    // .rodata:00000000000067F7                 db  72h ; r
    // .rodata:00000000000067F8                 db  65h ; e
    // .rodata:00000000000067F9                 db  66h ; f
    // .rodata:00000000000067FA                 db  65h ; e
    // .rodata:00000000000067FB                 db  72h ; r
    // .rodata:00000000000067FC                 db  65h ; e
    // .rodata:00000000000067FD                 db  6Eh ; n
    // .rodata:00000000000067FE                 db  63h ; c
    // .rodata:00000000000067FF                 db  65h ; e
    // .rodata:0000000000006800 xmmword_6800    xmmword 6E696C746C6167756265645F756E672Eh
    // .rodata:0000000000006800                                         ; DATA XREF: `<std[c48635be1e3e3079]::backtrace_rs::symbolize::gimli::Mapping>::new_debug`+201↓r
    // .rodata:0000000000006810 unk_6810        db  30h ; 0             ; DATA XREF: `<u64 as core[699fcedc7b8198c5]::fmt::Debug>::fmt`+13F↓o
    // .rodata:0000000000006810                                         ; `<usize as core[699fcedc7b8198c5]::fmt::Debug>::fmt`+142↓o ...
    // .rodata:0000000000006811                 db  31h ; 1
    // .rodata:0000000000006812                 db  32h ; 2
    // .rodata:0000000000006813                 db  33h ; 3
    // .rodata:0000000000006814                 db  34h ; 4
    // .rodata:0000000000006815                 db  35h ; 5
    // .rodata:0000000000006816                 db  36h ; 6

    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK
    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK
    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK
    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK
    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK
    // [autohidden] There are no xrefs to .rodata:00000000000067F0 -> OK

    let s: &'static str = xref_str!("hidden reference");
    dbg!(s);

    let arr: &'static [u32] = xref_array!(u32, [1, 2, 3]);
    dbg!(arr);

    let bytes: &'static [u8] = xref_array!(u8, b"ciphertext");
    dbg!(bytes);
}
