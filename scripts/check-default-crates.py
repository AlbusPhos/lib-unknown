#!/usr/bin/env python3
"""Compile and run separate downstream crates using each package's defaults."""

import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
examples = {
    "lib-unknown-types": """
        use lib_unknown_types::{buffer::StackBytes, str::StackStr, cstr::StackCStr};
        fn main() {
            let mut b = StackBytes::<8>::new();
            b.extend_from_slice(b"hi").unwrap();
            assert!(b.ct_eq(b"hi"));
            let _ = StackStr::<8>::new();
            let _ = StackCStr::<8>::new();
        }
    """,
    "lib-unknown-encoding": """
        use lib_unknown_encoding::{base64, hex};
        fn main() {
            let mut out = [0u8; 4];
            let (_, n) = hex::hex_encode(b"hi", &mut out, false);
            assert_eq!(&out[..n], b"6869");
            assert_eq!(base64::base64_encode_len(2, false), 4);
        }
    """,
    "lib-unknown-hash": """
        use lib_unknown_hash::{hashmap::SHashMap, LightHasher};
        fn main() {
            let _ = LightHasher::hash(b"hi");
            let mut map: SHashMap<&str, u32, 8> = SHashMap::with_seed(1);
            map.insert("answer", 42).unwrap();
            assert_eq!(map.get("answer"), Some(&42));
        }
    """,
    "lib-unknown-rand": """
        use lib_unknown_rand::{core::random, rngs::cwg::Cwg128, seed};
        fn main() { let _: u64 = random(); let _ = seed::probe(); let _ = core::mem::size_of::<Cwg128>(); }
    """,
    "lib-unknown-crypto": """
        use lib_unknown_crypto::chacha20::chacha20_0;
        fn main() {
            let mut data = *b"hello";
            chacha20_0(&mut data, &[0; 32], &[0; 12]).unwrap();
            chacha20_0(&mut data, &[0; 32], &[0; 12]).unwrap();
            assert_eq!(&data, b"hello");
        }
    """,
}

with tempfile.TemporaryDirectory(prefix="lib-unknown-defaults-") as directory:
    base = Path(directory)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(root / "target" / "default-feature-check")
    for index, (package, source) in enumerate(examples.items()):
        project = base / str(index)
        (project / "src").mkdir(parents=True)
        dependency_path = (root / "crates" / package).as_posix()
        (project / "Cargo.toml").write_text(
            f'[package]\nname = "default-check-{index}"\nversion = "0.1.0"\nedition = "2024"\n'
            f'[dependencies]\n{package} = {{ path = "{dependency_path}" }}\n'
        )
        (project / "src" / "main.rs").write_text(source)
        subprocess.run(["cargo", "run", "--quiet", "--manifest-path", str(project / "Cargo.toml")],
                       check=True, env=env)
        print(f"ok: independent default dependency {package}", flush=True)
