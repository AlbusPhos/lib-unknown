#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$SCRIPT_DIR/probe-runner/Cargo.toml"
TARGET_DIR="${ANTI_VM_TARGET_DIR:-/tmp/opencode/cargo-target/anti-vm/verify-runner}"
export CARGO_TARGET_DIR="$TARGET_DIR"

PROBES=(
  cpuid_hypervisor_signature
  cpuid_hypervisor_leaf_consistent
  bt_flags
  fprem_pc
  fsin_inf
  stack_overflow
  vex_three_operand
  vminss_daz
  dmi_fingerprint
  pci_virtual_device
  lse_signed_minmax
  macos_hypervisor_present
  cpuid_virtual_brand
  cpuid_identity_consistent
  x87_control_word_anomaly
  arm64_dt_hypervisor
  sysfs_hypervisor_type
  windows_acpi_hypervisor_vendor
)

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

command -v cargo >/dev/null 2>&1 || die "cargo not found"
[[ -f "$MANIFEST" ]] || die "missing $MANIFEST"

TMP_ROOT="/tmp/opencode"
mkdir -p "$TMP_ROOT"
TMP_DIR="$(mktemp -d "$TMP_ROOT/anti-vm-verify.XXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT

status_of() {
  local file="$1" probe="$2"
  sed -n "s/^${probe}=//p" "$file"
}

validate_output() {
  local label="$1" file="$2"
  local ok=0
  local probe value expected actual
  expected="${#PROBES[@]}"

  actual="$(wc -l <"$file" | tr -d '[:space:]')"
  if [[ "$actual" -ne "$expected" ]]; then
    printf '[%s] expected %d probe lines, got %s\n' "$label" "$expected" "$actual" >&2
    ok=1
  fi

  for probe in "${PROBES[@]}"; do
    value="$(status_of "$file" "$probe")"
    case "$value" in
      pass | risk | none) ;;
      error)
        printf '[%s] token verification failed for %s\n' "$label" "$probe" >&2
        ok=1
        ;;
      *)
        printf '[%s] missing or invalid line for %s\n' "$label" "$probe" >&2
        ok=1
        ;;
    esac
  done
  return "$ok"
}

check_expected() {
  local label="$1" file="$2" probe="$3" expected="$4"
  local actual allowed
  actual="$(status_of "$file" "$probe")"
  for allowed in $expected; do
    if [[ "$actual" == "$allowed" ]]; then
      return 0
    fi
  done
  printf '[%s] unexpected status for %s: got %s (expected: %s)\n' \
    "$label" "$probe" "${actual:-missing}" "$expected" >&2
  return 1
}

validate_native_expectations() {
  local label="$1" file="$2"
  local arch="${3:-$(uname -m)}"
  local ok=0
  local probe

  if [[ "$arch" != "x86_64" ]]; then
    printf '[info] %s: skipping x86_64-specific expectations on %s\n' "$label" "$arch" >&2
    return 0
  fi

  # x86_64 原生可判定的探针不得为 none / error。
  for probe in \
    cpuid_hypervisor_signature \
    cpuid_hypervisor_leaf_consistent \
    bt_flags \
    fprem_pc \
    fsin_inf \
    stack_overflow \
    x87_control_word_anomaly \
    cpuid_virtual_brand \
    cpuid_identity_consistent; do
    check_expected "$label" "$file" "$probe" "pass risk" || ok=1
  done

  # AVX 探针受 CPU / OS 特性门控。
  for probe in vex_three_operand vminss_daz; do
    check_expected "$label" "$file" "$probe" "pass risk none" || ok=1
  done

  # 非对应平台 / 架构的探针在原生 x86_64 Linux 必须为 none。
  for probe in \
    lse_signed_minmax \
    arm64_dt_hypervisor \
    macos_hypervisor_present \
    windows_acpi_hypervisor_vendor; do
    check_expected "$label" "$file" "$probe" "none" || ok=1
  done

  # 环境相关探针允许三态。
  for probe in sysfs_hypervisor_type dmi_fingerprint pci_virtual_device; do
    check_expected "$label" "$file" "$probe" "pass risk none" || ok=1
  done

  return "$ok"
}

validate_qemu_expectations() {
  local label="$1" file="$2"
  local ok=0
  local probe actual item expected

  for probe in "${PROBES[@]}"; do
    actual="$(status_of "$file" "$probe")"
    if [[ "$actual" == "error" ]]; then
      printf '[%s] token verification failed for %s\n' "$label" "$probe" >&2
      ok=1
    fi
  done

  # 确定性 QEMU TCG 预期；QEMU 版本差异仅告警，error 已在上方判为失败。
  for item in \
    cpuid_hypervisor_signature:risk \
    cpuid_hypervisor_leaf_consistent:pass \
    cpuid_virtual_brand:risk; do
    probe="${item%%:*}"
    expected="${item#*:}"
    actual="$(status_of "$file" "$probe")"
    if [[ "$actual" != "$expected" ]]; then
      printf '[warn] [%s] expected %s=%s, got %s\n' \
        "$label" "$probe" "$expected" "${actual:-missing}" >&2
    fi
  done

  return "$ok"
}

echo "== build probe-runner =="
echo "CARGO_TARGET_DIR=$CARGO_TARGET_DIR"
cargo build --locked --quiet --manifest-path "$MANIFEST"
BIN="$CARGO_TARGET_DIR/debug/probe-runner"
[[ -x "$BIN" ]] || die "built binary not found: $BIN"

echo
echo "== native x86_64 =="
if ! "$BIN" >"$TMP_DIR/native.out" 2>"$TMP_DIR/native.err"; then
  cat "$TMP_DIR/native.err" >&2
  die "native probe-runner failed to run"
fi
cat "$TMP_DIR/native.out"
validate_output native "$TMP_DIR/native.out" || die "native probe output is invalid"
validate_native_expectations native "$TMP_DIR/native.out" \
  || die "native probe applicability/semantics expectations failed"

qemu_default_ok=0
qemu_max_ok=0
QEMU_BIN=""

if QEMU_BIN="$(command -v qemu-x86_64 2>/dev/null)"; then
  echo
  echo "== qemu-x86_64 (default CPU) =="
  if "$QEMU_BIN" "$BIN" >"$TMP_DIR/qemu.out" 2>"$TMP_DIR/qemu.err"; then
    cat "$TMP_DIR/qemu.out"
    validate_qemu_expectations qemu "$TMP_DIR/qemu.out" \
      || die "qemu-x86_64 probe token verification failed"
    if validate_output qemu "$TMP_DIR/qemu.out"; then
      qemu_default_ok=1
    else
      echo "[warn] qemu-x86_64 returned invalid or error statuses" >&2
    fi
  else
    echo "[warn] qemu-x86_64 failed to run" >&2
    sed 's/^/[warn] /' "$TMP_DIR/qemu.err" >&2
    echo "[hint] qemu-x86_64 must see the dynamic ELF interpreter and the binary in the emulated filesystem; keep them accessible on the same filesystem." >&2
  fi

  echo
  echo "== qemu-x86_64 -cpu max =="
  if "$QEMU_BIN" -cpu max "$BIN" >"$TMP_DIR/qemu-max.out" 2>"$TMP_DIR/qemu-max.err"; then
    cat "$TMP_DIR/qemu-max.out"
    validate_qemu_expectations qemu-max "$TMP_DIR/qemu-max.out" \
      || die "qemu-x86_64 -cpu max probe token verification failed"
    if validate_output "qemu-max" "$TMP_DIR/qemu-max.out"; then
      qemu_max_ok=1
    else
      echo "[warn] qemu-x86_64 -cpu max returned invalid or error statuses" >&2
    fi
  else
    echo "[warn] qemu-x86_64 -cpu max failed to run" >&2
    sed 's/^/[warn] /' "$TMP_DIR/qemu-max.err" >&2
    echo "[hint] qemu-x86_64 must see the dynamic ELF interpreter and the binary in the emulated filesystem; keep them accessible on the same filesystem." >&2
  fi
else
  echo
  echo "[skip] qemu-x86_64 not found; skipping emulated comparisons"
fi

echo
echo "== comparison =="
printf '%-34s %-8s %-8s %-8s\n' "probe" "native" "qemu" "qemu-max"
for probe in "${PROBES[@]}"; do
  native_value="$(status_of "$TMP_DIR/native.out" "$probe")"
  qemu_value="-"
  qemu_max_value="-"
  if [[ "$qemu_default_ok" -eq 1 ]]; then
    qemu_value="$(status_of "$TMP_DIR/qemu.out" "$probe")"
  fi
  if [[ "$qemu_max_ok" -eq 1 ]]; then
    qemu_max_value="$(status_of "$TMP_DIR/qemu-max.out" "$probe")"
  fi
  printf '%-34s %-8s %-8s %-8s\n' "$probe" "$native_value" "$qemu_value" "$qemu_max_value"
done
