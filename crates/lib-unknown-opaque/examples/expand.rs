// SPDX-License-Identifier: MPL-2.0

//! `lib-unknown-opaque` 宏展开与校验验证示例。

use lib_unknown_opaque::opaque_true;
use lib_unknown_opaque::verify_with;

fn main() {
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
    verify_with(opaque_true!(9999), (), |_| println!("ok"), |_| panic!());
}
