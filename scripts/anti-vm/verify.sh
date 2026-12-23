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

qemu_default_ok=0
qemu_max_ok=0
QEMU_BIN=""

if QEMU_BIN="$(command -v qemu-x86_64 2>/dev/null)"; then
  echo
  echo "== qemu-x86_64 (default CPU) =="
  if "$QEMU_BIN" "$BIN" >"$TMP_DIR/qemu.out" 2>"$TMP_DIR/qemu.err"; then
    cat "$TMP_DIR/qemu.out"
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
