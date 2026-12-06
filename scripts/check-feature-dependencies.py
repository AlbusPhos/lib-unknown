#!/usr/bin/env python3
"""Check feature propagation and unwanted dependencies in isolated Cargo graphs."""

import subprocess


def graph(package, features, target=None, defaults=False):
    command = [
        "cargo", "tree", "--locked", "-p", package, "-e", "normal,build",
        "--prefix", "none", "--format", "{p}|{f}",
    ]
    if not defaults:
        command.append("--no-default-features")
    if features:
        command += ["--features", ",".join(features)]
    if target:
        command += ["--target", target]
    output = subprocess.check_output(command, text=True)
    packages = {}
    for line in output.splitlines():
        name, feature_list = line.split("|", 1)
        name = name.split()[0]
        feature_list = feature_list.removesuffix(" (*)")
        packages.setdefault(name, set()).update(filter(None, feature_list.split(",")))
    return packages


def require(graph_data, package, feature=None):
    assert package in graph_data, f"missing {package}: {graph_data}"
    if feature:
        assert feature in graph_data[package], f"missing {package}/{feature}: {graph_data}"


def absent(graph_data, *packages):
    for package in packages:
        assert package not in graph_data, f"unexpected {package}: {graph_data}"


def check(label, package, features, required=(), excluded=(), target=None):
    result = graph(package, features, target)
    for name, feature in required:
        require(result, name, feature)
    absent(result, *excluded)
    print(f"ok: {label}")
    return result


facade = "lib-unknown"
for package, expected, excluded in [
    ("lib-unknown-types", ["types", "types-buffer", "types-str", "types-cstr"], ["alloc"]),
    ("lib-unknown-encoding", ["encoding", "encoding-hex", "encoding-base64", "encoding-hb2"], ["alloc"]),
    ("lib-unknown-hash", ["hash", "hash-core", "hash-hashmap", "hash-seed"], []),
    ("lib-unknown-rand", ["rand", "rand-default", "rand-core", "rand-seed", "rand-cwg", "rand-chacha", "rand-xoshiro"], ["std"]),
    ("lib-unknown-crypto", ["crypto", "crypto-core", "crypto-chacha20", "crypto-mse", "crypto-mse2"], []),
]:
    data = graph(package, [], defaults=True)
    for feature in expected:
        require(data, package, feature)
    for feature in excluded:
        assert feature not in data[package], f"unexpected {package}/{feature}"
    print(f"ok: {package} default features")

for facade_feature, package, expected, excluded in [
    ("types-buffer", "lib-unknown-types", "types-buffer", ["default", "types-str", "types-cstr"]),
    ("encoding-hex", "lib-unknown-encoding", "encoding-hex", ["default", "encoding-base64", "encoding-hb2"]),
    ("hash-core", "lib-unknown-hash", "hash-core", ["default", "hash-hashmap"]),
    ("rand-seed", "lib-unknown-rand", "rand-seed", ["default", "rand-core", "rand-cwg"]),
    ("crypto-core", "lib-unknown-crypto", "crypto-core", ["default", "crypto-chacha20"]),
]:
    data = graph(facade, [facade_feature])
    require(data, package, expected)
    for feature in excluded:
        assert feature not in data[package], f"unexpected {package}/{feature} via {facade_feature}"
    print(f"ok: facade {facade_feature} does not enable {package} defaults")

optional = [
    "lib-unknown-lock", "lib-unknown-crypto", "lib-unknown-rand",
    "lib-unknown-types", "lib-unknown-sys", "lib-unknown-hash",
    "lib-unknown-encoding", "lib-unknown-opaque", "lib-unknown-compiletest",
]
check("facade reproducible alone", facade, ["reproducible"],
      [("lib-unknown-polymorphism", "reproducible")], optional)
check("facade alloc alone", facade, ["alloc"],
      [("lib-unknown-errors", "alloc")], optional)
check("types with alloc and reproducible", facade, ["types", "alloc", "reproducible"],
      [("lib-unknown-types", "alloc"), ("lib-unknown-types", "reproducible"),
       ("lib-unknown-polymorphism", "reproducible")],
      [name for name in optional if name != "lib-unknown-types"])
check("rand seed with reproducible", "lib-unknown-rand", ["rand-seed", "reproducible"],
      [("lib-unknown-seed", None)], ["lib-unknown-polymorphism", "lib-unknown-crypto"])
check("rand core with reproducible", "lib-unknown-rand", ["rand-core", "reproducible"],
      [("lib-unknown-polymorphism", "reproducible")])

for feature, package in [
    ("lock", "lib-unknown-lock"), ("crypto-core", "lib-unknown-crypto"),
    ("rand-core", "lib-unknown-rand"), ("types-buffer", "lib-unknown-types"),
    ("sys-unix", "lib-unknown-sys"), ("sys-win-evasion-fsgsbase", "lib-unknown-sys"),
    ("hash-core", "lib-unknown-hash"),
    ("encoding-hex", "lib-unknown-encoding"), ("opaque", "lib-unknown-opaque"),
]:
    check(f"{feature} forwards reproducible", facade, [feature, "reproducible"],
          [(package, "reproducible"), ("lib-unknown-polymorphism", "reproducible")])

for feature, package in [
    ("types-buffer", "lib-unknown-types"), ("rand-core", "lib-unknown-rand"),
    ("encoding-hex", "lib-unknown-encoding"),
]:
    check(f"{feature} forwards alloc", facade, [feature, "alloc"], [(package, "alloc")])

for target in ["wasm32-unknown-unknown", "armv7-linux-androideabi"]:
    check(f"reproducible does not activate sys on {target}", facade, ["reproducible"],
          [("lib-unknown-polymorphism", "reproducible")], optional, target)

for package in [facade, "lib-unknown-rand"]:
    combined = graph(package, ["rand"])
    expanded = graph(package, ["rand-default", "rand-chacha", "rand-xoshiro"])
    combined.pop(package)
    expanded.pop(package)
    assert combined == expanded, f"{package}: rand dependency closure changed"
    print(f"ok: {package} rand closure")
