#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Tier B external ARM64 Linux 16 KiB KVM end-to-end verification harness for arm-mac-kvm.
# Runs directly on a 16 KiB ARM64 Linux KVM host or remotely via SSH (--host / ARM_MAC_KVM_TEST_HOST),
# supports zero-MacBook-load GHA artifact handoff (--from-gha-artifact <run-id|local-dir>),
# self-test validation (--dry-run-harness), and strict non-TCG-substitution enforcement
# (--simulate-tcg-only exits 3).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DRY_RUN_HARNESS=0
SIMULATE_TCG_ONLY=0
FROM_GHA_ARTIFACT=""
REMOTE_HOST="${ARM_MAC_KVM_TEST_HOST:-}"
BASE_IMAGE="macos-27.2.1"
OUT_PATH="out/tier-b-kvm-report.json"
STATE_DIR="${ARM_MAC_KVM_STATE_DIR:-${XDG_STATE_HOME:-${HOME}/.local/state}/arm-mac-kvm}"
QEMU_BIN_OVERRIDE=""
ARTIFACT_STAGING_DIR=""
TEMP_WORK_DIR=""

readonly EXIT_OK=0
readonly EXIT_ERROR=1
readonly EXIT_USAGE=2
readonly EXIT_TCG_REJECTED=3

cleanup() {
  if [[ -n "${TEMP_WORK_DIR}" && -d "${TEMP_WORK_DIR}" ]]; then
    rm -rf "${TEMP_WORK_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/ci-tier-b-kvm-e2e.sh [OPTIONS]

Tier B ARM64 Linux 16 KiB KVM end-to-end verification harness for arm-mac-kvm.
TCG-only execution NEVER satisfies Tier B KVM verification (IS-5).

Options:
  --dry-run-harness                  Run complete harness self-test without a live
                                     /dev/kvm host (validates JSON schema, phase
                                     ordering, artifact handoff parsing, and mock
                                     KVM transcript assertions).
  --simulate-tcg-only                Negative QA gate: simulate a TCG-only host
                                     (missing /dev/kvm or TCG-as-KVM substitution)
                                     and exit non-zero (3) refusing verification.
  --from-gha-artifact <id|dir>       Download Tier A ubuntu-24.04-arm host-stack
                                     artifact via `gh run download <run-id>` (when
                                     numeric) or load from a local directory, verify
                                     build-receipt.json SHA-256 checksums, and stage
                                     binaries without local rebuilding.
  --host <user@ip>                   Remote 16 KiB ARM64 Linux KVM host over SSH
                                     (overrides ARM_MAC_KVM_TEST_HOST env var).
  --base-image <name>                Base macOS image name (default: macos-27.2.1).
  --out <path>                       Output JSON report path
                                     (default: out/tier-b-kvm-report.json).
  --state-dir <dir>                  Override arm-mac-kvm state directory.
  --help, -h                         Show this help message and exit.
EOF
}

die_usage() {
  local msg="$1"
  printf 'ERROR: %s\n\n' "${msg}" >&2
  usage >&2
  exit "${EXIT_USAGE}"
}

log_info() {
  printf '[tier-b-e2e] %s\n' "$1" >&2
}

log_error() {
  printf '[tier-b-e2e] ERROR: %s\n' "$1" >&2
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run-harness)
        DRY_RUN_HARNESS=1
        shift
        ;;
      --simulate-tcg-only)
        SIMULATE_TCG_ONLY=1
        shift
        ;;
      --from-gha-artifact)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--from-gha-artifact requires a numeric GHA run-id or local directory path"
        fi
        FROM_GHA_ARTIFACT="$2"
        shift 2
        ;;
      --from-gha-artifact=*)
        FROM_GHA_ARTIFACT="${1#*=}"
        if [[ -z "${FROM_GHA_ARTIFACT}" ]]; then
          die_usage "--from-gha-artifact requires a numeric GHA run-id or local directory path"
        fi
        shift
        ;;
      --host)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--host requires a <user@ip> SSH target"
        fi
        REMOTE_HOST="$2"
        shift 2
        ;;
      --host=*)
        REMOTE_HOST="${1#*=}"
        if [[ -z "${REMOTE_HOST}" ]]; then
          die_usage "--host requires a <user@ip> SSH target"
        fi
        shift
        ;;
      --base-image)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--base-image requires an image name"
        fi
        BASE_IMAGE="$2"
        shift 2
        ;;
      --base-image=*)
        BASE_IMAGE="${1#*=}"
        if [[ -z "${BASE_IMAGE}" ]]; then
          die_usage "--base-image requires an image name"
        fi
        shift
        ;;
      --out)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--out requires an output file path"
        fi
        OUT_PATH="$2"
        shift 2
        ;;
      --out=*)
        OUT_PATH="${1#*=}"
        if [[ -z "${OUT_PATH}" ]]; then
          die_usage "--out requires an output file path"
        fi
        shift
        ;;
      --state-dir)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--state-dir requires a directory path"
        fi
        STATE_DIR="$2"
        shift 2
        ;;
      --state-dir=*)
        STATE_DIR="${1#*=}"
        if [[ -z "${STATE_DIR}" ]]; then
          die_usage "--state-dir requires a directory path"
        fi
        shift
        ;;
      --help|-h)
        usage
        exit "${EXIT_OK}"
        ;;
      *)
        die_usage "Unknown argument: $1"
        ;;
    esac
  done
}

resolve_out_path() {
  if [[ "${OUT_PATH}" == /* ]]; then
    printf '%s\n' "${OUT_PATH}"
  else
    printf '%s/%s\n' "${REPO_ROOT}" "${OUT_PATH}"
  fi
}

# Verify build-receipt.json SHA-256 checksums inside an artifact directory and stage binaries.
verify_and_stage_artifact_dir() {
  local artifact_dir="$1"
  local summary_out="$2"

  if [[ ! -d "${artifact_dir}" ]]; then
    log_error "Artifact directory does not exist: ${artifact_dir}"
    return "${EXIT_ERROR}"
  fi

  local receipt_path=""
  if [[ -f "${artifact_dir}/build-receipt.json" ]]; then
    receipt_path="${artifact_dir}/build-receipt.json"
  else
    receipt_path="$(find "${artifact_dir}" -maxdepth 3 -type f -name 'build-receipt.json' | head -n 1 || true)"
  fi

  if [[ -z "${receipt_path}" || ! -f "${receipt_path}" ]]; then
    log_error "Missing build-receipt.json in artifact directory: ${artifact_dir}"
    return "${EXIT_ERROR}"
  fi

  local receipt_root
  receipt_root="$(dirname "${receipt_path}")"

  python3 - "${receipt_path}" "${receipt_root}" "${summary_out}" <<'PY'
import hashlib
import json
import os
import sys

receipt_path, receipt_root, summary_out = sys.argv[1:4]

with open(receipt_path, "r", encoding="utf-8") as fh:
    receipt = json.load(fh)

if receipt.get("schema_version") != 1:
    sys.stderr.write(
        f"ERROR: Unsupported build-receipt.json schema_version: {receipt.get('schema_version')!r}\n"
    )
    sys.exit(1)

components = receipt.get("components")
if not isinstance(components, dict) or not components:
    sys.stderr.write("ERROR: build-receipt.json has no components\n")
    sys.exit(1)

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

verified = []
errors = []

for comp_name, comp_data in components.items():
    artifacts = comp_data.get("artifacts", [])
    if not isinstance(artifacts, list):
        errors.append(f"Component '{comp_name}' artifacts field is not a list")
        continue
    for entry in artifacts:
        rel_path = entry.get("path", "")
        expected_sha = entry.get("sha256", "")
        if not rel_path or not expected_sha:
            errors.append(f"Malformed artifact entry in component '{comp_name}': {entry!r}")
            continue
        full_path = os.path.join(receipt_root, rel_path)
        if not os.path.isfile(full_path):
            errors.append(f"Missing artifact file listed in receipt: {rel_path}")
            continue
        actual_sha = sha256_file(full_path)
        if actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}"
            )
            continue
        verified.append({"component": comp_name, "path": rel_path, "sha256": actual_sha})

# Also verify optional SHA256SUMS file if present
sums_file = os.path.join(receipt_root, "SHA256SUMS")
if os.path.isfile(sums_file):
    with open(sums_file, "r", encoding="utf-8") as sfh:
        for lineno, raw in enumerate(sfh, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                errors.append(f"SHA256SUMS:{lineno}: malformed line")
                continue
            exp_hash, rel = parts[0], parts[1].lstrip("*")
            target = os.path.join(receipt_root, rel)
            if not os.path.isfile(target):
                errors.append(f"SHA256SUMS:{lineno}: missing file {rel}")
                continue
            act_hash = sha256_file(target)
            if act_hash != exp_hash:
                errors.append(
                    f"SHA256SUMS:{lineno}: hash mismatch for {rel} (expected {exp_hash}, got {act_hash})"
                )

if errors:
    for err in errors:
        sys.stderr.write(f"ARTIFACT CHECKSUM ERROR: {err}\n")
    sys.exit(1)

summary = {
    "receipt_path": receipt_path,
    "receipt_root": receipt_root,
    "receipt_verified": True,
    "files_verified": len(verified),
    "components": sorted(components.keys()),
}
with open(summary_out, "w", encoding="utf-8") as out_fh:
    json.dump(summary, out_fh, indent=2)
    out_fh.write("\n")
PY

  ARTIFACT_STAGING_DIR="${receipt_root}"
  if [[ -x "${receipt_root}/qemu/bin/qemu-system-aarch64" ]]; then
    QEMU_BIN_OVERRIDE="${receipt_root}/qemu/bin/qemu-system-aarch64"
  fi
  local bin_dir
  for bin_dir in \
    "${receipt_root}/bin" \
    "${receipt_root}/qemu/bin" \
    "${receipt_root}/ambrosia" \
    "${receipt_root}/reims-restore"; do
    if [[ -d "${bin_dir}" ]]; then
      PATH="${bin_dir}:${PATH}"
    fi
  done
  export PATH
  log_info "Verified and staged host-stack artifact from ${receipt_root}"
}

prepare_gha_artifact() {
  local spec="$1"
  local summary_out="$2"

  if [[ "${spec}" =~ ^[0-9]+$ ]]; then
    if ! command -v gh >/dev/null 2>&1; then
      log_error "GitHub CLI ('gh') is required to download GHA run-id ${spec}"
      return "${EXIT_ERROR}"
    fi
    local dl_dir="${TEMP_WORK_DIR}/gha-run-${spec}"
    mkdir -p "${dl_dir}"
    log_info "Downloading Tier A GHA ubuntu-24.04-arm artifact from run ${spec}..."
    if ! gh run download "${spec}" --dir "${dl_dir}" --pattern '*host-stack*' 2>/dev/null; then
      gh run download "${spec}" --dir "${dl_dir}"
    fi
    verify_and_stage_artifact_dir "${dl_dir}" "${summary_out}"
  elif [[ -d "${spec}" ]]; then
    verify_and_stage_artifact_dir "${spec}" "${summary_out}"
  else
    log_error "--from-gha-artifact '${spec}' is neither a numeric GHA run-id nor an existing local directory"
    return "${EXIT_ERROR}"
  fi
}

# Validate final tier-b-kvm-report.json schema and invariants.
validate_report_schema() {
  local report_file="$1"
  local expected_mode="$2"

  python3 - "${report_file}" "${expected_mode}" <<'PY'
import json
import sys

report_file, expected_mode = sys.argv[1:3]

with open(report_file, "r", encoding="utf-8") as fh:
    report = json.load(fh)

required_keys = [
    "schema_version",
    "tier",
    "mode",
    "generated_at_utc",
    "base_image",
    "accel_verified",
    "kvm_verified",
    "host_page_size",
    "pac_profile",
    "cntfrq_hz",
    "boot_seconds",
    "cow_clone_seconds",
    "timer_drift_pct",
    "unhandled_msr_traps",
    "kernel_panics",
    "guest_uname",
    "guest_sw_vers",
    "guest_workloads",
    "exit_code_parity",
    "base_image_immutable",
    "orphan_qemu_pids",
    "tcg_baseline",
    "phases",
    "verdict",
]

missing = [k for k in required_keys if k not in report]
if missing:
    sys.stderr.write(f"SCHEMA ERROR: Missing required keys in {report_file}: {missing}\n")
    sys.exit(1)

if report["tier"] != "B-external-arm64-16k-kvm":
    sys.stderr.write(f"SCHEMA ERROR: Unexpected tier: {report['tier']!r}\n")
    sys.exit(1)

if report["mode"] != expected_mode:
    sys.stderr.write(
        f"SCHEMA ERROR: Unexpected mode {report['mode']!r} (expected {expected_mode!r})\n"
    )
    sys.exit(1)

if report["tcg_baseline"].get("counts_as_kvm_verification") is not False:
    sys.stderr.write("SCHEMA ERROR: tcg_baseline.counts_as_kvm_verification must be false (IS-5)\n")
    sys.exit(1)

expected_phase_ids = [
    "stage_0_preflight",
    "stage_1_tcg_baseline",
    "stage_2_kvm_gate",
    "stage_3_guest_workload",
    "stage_4_cleanup_immutability",
]
actual_phase_ids = [p.get("id") for p in report["phases"]]
if actual_phase_ids != expected_phase_ids:
    sys.stderr.write(
        f"SCHEMA ERROR: Phase order mismatch: got {actual_phase_ids}, expected {expected_phase_ids}\n"
    )
    sys.exit(1)

if report["verdict"] == "PASS":
    if report["accel_verified"] is not True or report["kvm_verified"] is not True:
        sys.stderr.write("SCHEMA ERROR: PASS verdict requires accel_verified=true and kvm_verified=true\n")
        sys.exit(1)
    if report["host_page_size"] != 16384:
        sys.stderr.write(f"SCHEMA ERROR: PASS verdict requires host_page_size==16384, got {report['host_page_size']}\n")
        sys.exit(1)
    if report["unhandled_msr_traps"] != 0 or report["kernel_panics"] != 0:
        sys.stderr.write("SCHEMA ERROR: PASS verdict requires zero unhandled MSR traps and zero panics\n")
        sys.exit(1)
    if float(report["timer_drift_pct"]) >= 1.0:
        sys.stderr.write(f"SCHEMA ERROR: PASS verdict requires timer_drift_pct < 1.0, got {report['timer_drift_pct']}\n")
        sys.exit(1)
    if report["base_image_immutable"] is not True or report["orphan_qemu_pids"] != 0:
        sys.stderr.write("SCHEMA ERROR: PASS verdict requires immutable base image and zero orphan QEMU PIDs\n")
        sys.exit(1)
    parity = report["exit_code_parity"]
    if not (
        parity.get("true_exit") == 0
        and parity.get("false_exit") == 1
        and parity.get("exit42_exit") == 42
        and parity.get("passed") is True
    ):
        sys.stderr.write(f"SCHEMA ERROR: PASS verdict requires exit_code_parity passed, got {parity!r}\n")
        sys.exit(1)
PY
}

# Negative QA gate: --simulate-tcg-only MUST exit 3 and explicitly refuse TCG-as-KVM verification.
run_simulate_tcg_only() {
  local out_abs="$1"
  local out_dir
  out_dir="$(dirname "${out_abs}")"
  mkdir -p "${out_dir}"

  python3 - "${out_abs}" "${BASE_IMAGE}" <<'PY'
import datetime
import json
import sys

out_abs, base_image = sys.argv[1:3]

report = {
    "schema_version": 1,
    "tier": "B-external-arm64-16k-kvm",
    "mode": "simulate-tcg-only",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "base_image": base_image,
    "accel_verified": False,
    "kvm_verified": False,
    "host_page_size": 16384,
    "pac_profile": "arm64-xlate-required",
    "cntfrq_hz": 25000000,
    "boot_seconds": None,
    "cow_clone_seconds": None,
    "timer_drift_pct": None,
    "unhandled_msr_traps": None,
    "kernel_panics": None,
    "guest_uname": None,
    "guest_sw_vers": None,
    "guest_workloads": {
        "cargo": {"executed": False, "passed": False},
        "bun": {"executed": False, "passed": False},
        "codesign": {"executed": False, "passed": False},
    },
    "exit_code_parity": {
        "true_exit": None,
        "false_exit": None,
        "exit42_exit": None,
        "passed": False,
    },
    "base_image_immutable": True,
    "orphan_qemu_pids": 0,
    "tcg_baseline": {
        "attempted": True,
        "passed": True,
        "counts_as_kvm_verification": False,
    },
    "artifact_handoff": {
        "source": None,
        "receipt_verified": False,
        "files_verified": 0,
    },
    "phases": [
        {
            "id": "stage_0_preflight",
            "status": "FAIL",
            "details": "Simulated host has no /dev/kvm R/W access; only TCG software emulation is available.",
        },
        {
            "id": "stage_1_tcg_baseline",
            "status": "SKIPPED",
            "details": "TCG-only baseline cannot substitute for KVM hardware acceleration.",
        },
        {
            "id": "stage_2_kvm_gate",
            "status": "FAIL",
            "details": "Blocked: /dev/kvm unavailable; refusing to accept --accel tcg as Tier B KVM verification (IS-5).",
        },
        {
            "id": "stage_3_guest_workload",
            "status": "SKIPPED",
            "details": "Skipped because KVM gate failed.",
        },
        {
            "id": "stage_4_cleanup_immutability",
            "status": "SKIPPED",
            "details": "No KVM instance launched.",
        },
    ],
    "verdict": "FAIL",
    "failure_reason": "TCG-only execution CANNOT satisfy Tier B KVM verification (IS-5): /dev/kvm R/W access on a 16 KiB ARM64 Linux host is mandatory.",
}

with open(out_abs, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")
PY

  validate_report_schema "${out_abs}" "simulate-tcg-only"
  log_error "REFUSED (IS-5): TCG-only execution CANNOT satisfy Tier B KVM verification!"
  log_error "Simulated host lacks /dev/kvm R/W access (or attempted --accel tcg substitution for Stage 2 KVM gate)."
  log_error "Report written with verdict=FAIL, accel_verified=false to: ${out_abs}"
  exit "${EXIT_TCG_REJECTED}"
}

# Self-test harness mode runnable on darwin/arm64 or any host without /dev/kvm.
run_dry_run_harness() {
  local out_abs="$1"
  local out_dir
  out_dir="$(dirname "${out_abs}")"
  mkdir -p "${out_dir}"

  local artifact_summary_json="${TEMP_WORK_DIR}/artifact-summary.json"
  local artifact_source="synthetic-dry-run-fixture"

  if [[ -n "${FROM_GHA_ARTIFACT}" ]]; then
    artifact_source="${FROM_GHA_ARTIFACT}"
    prepare_gha_artifact "${FROM_GHA_ARTIFACT}" "${artifact_summary_json}"
  else
    # Build a synthetic GHA host-stack artifact directory with build-receipt.json
    # and exercise the exact SHA-256 verification path.
    local mock_art="${TEMP_WORK_DIR}/mock-gha-host-stack"
    mkdir -p "${mock_art}/linux" "${mock_art}/qemu/bin" "${mock_art}/ambrosia" "${mock_art}/reims-restore"
    printf 'mock-arm64-16k-kernel-image\n' > "${mock_art}/linux/Image"
    printf 'CONFIG_ARM64_16K_PAGES=y\nCONFIG_KVM=y\n' > "${mock_art}/linux/kernel.config"
    printf '#!/usr/bin/env bash\necho "mock qemu-system-aarch64 vmapple"\n' > "${mock_art}/qemu/bin/qemu-system-aarch64"
    chmod +x "${mock_art}/qemu/bin/qemu-system-aarch64"
    printf '#!/usr/bin/env bash\necho "mock ambrosia"\n' > "${mock_art}/ambrosia/ambrosia"
    chmod +x "${mock_art}/ambrosia/ambrosia"
    printf '#!/usr/bin/env bash\necho "mock reims-restore"\n' > "${mock_art}/reims-restore/reims-restore"
    chmod +x "${mock_art}/reims-restore/reims-restore"

    python3 - "${mock_art}" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()

def entry(rel: str) -> dict:
    return {"path": rel, "sha256": sha256_file(os.path.join(root, rel))}

receipt = {
    "schema_version": 1,
    "generated_at_utc": "2026-01-01T00:00:00+00:00",
    "host": {"system": "Linux", "machine": "aarch64", "release": "6.12.0-16k"},
    "requires_sudo": False,
    "deb_packaging": False,
    "selected_component": "all",
    "components": {
        "linux": {"artifacts": [entry("linux/Image"), entry("linux/kernel.config")]},
        "qemu": {"artifacts": [entry("qemu/bin/qemu-system-aarch64")]},
        "ambrosia": {"artifacts": [entry("ambrosia/ambrosia")]},
        "reims-restore": {"artifacts": [entry("reims-restore/reims-restore")]},
    },
}

with open(os.path.join(root, "build-receipt.json"), "w", encoding="utf-8") as fh:
    json.dump(receipt, fh, indent=2)
    fh.write("\n")
PY

    verify_and_stage_artifact_dir "${mock_art}" "${artifact_summary_json}"
  fi

  # Validate mock KVM console log, dmesg transcript, host-doctor JSON, and timer math
  python3 - "${out_abs}" "${BASE_IMAGE}" "${artifact_summary_json}" "${artifact_source}" <<'PY'
import datetime
import json
import re
import sys

out_abs, base_image, artifact_summary_path, artifact_source = sys.argv[1:5]

with open(artifact_summary_path, "r", encoding="utf-8") as fh:
    artifact_summary = json.load(fh)

# Mock Stage 0: host-doctor --json output for an ARM64 16 KiB KVM host (e.g., Graviton4)
mock_doctor = {
    "status": "ready",
    "arch": "aarch64",
    "os": "linux",
    "page_size_bytes": 16384,
    "kvm_accessible": True,
    "cntfrq_hz": 50000000,
    "pac_profile": "arm64-pac-allowlisted",
    "xlate_profile": "arm64-pac-allowlisted",
    "xlate_required": False,
    "qemu_vmapple_available": True,
    "cow_supported": True,
}
assert mock_doctor["page_size_bytes"] == 16384
assert mock_doctor["kvm_accessible"] is True

# Mock Stage 2: console log & dmesg scan for panics and unhandled ESR_EL2 MSR traps
mock_console_log = "\n".join([
    "[vmapple] Ambrosia headless firmware booting XNU arm64e...",
    "[xnu] rtclock_init: timebase_frequency=50000000 numer=20 denom=1",
    "[launchd] sshd listening on 127.0.0.1:22",
])
mock_dmesg_log = "\n".join([
    "[  100.012345] kvm [4210]: vmapple guest initialized on 16K host pages",
    "[  100.012900] kvm-arm64: CNTFRQ_EL0=50000000 Hz exposed to vmapple guest",
])

panic_re = re.compile(r"panic\(cpu|Debugger called:")
msr_trap_re = re.compile(r"kvm-arm64:\s+unhandled S3_|Unsupported guest sys_reg access")

kernel_panics = len(panic_re.findall(mock_console_log))
unhandled_msr_traps = len(msr_trap_re.findall(mock_dmesg_log)) + len(msr_trap_re.findall(mock_console_log))
assert kernel_panics == 0
assert unhandled_msr_traps == 0

# Mock Stage 2: 60s CNTFRQ_EL0 wall-clock drift calculation
host_elapsed_s = 60.012
guest_elapsed_s = 60.045
timer_drift_pct = round(abs(guest_elapsed_s - host_elapsed_s) / host_elapsed_s * 100.0, 4)
assert timer_drift_pct < 1.0

report = {
    "schema_version": 1,
    "tier": "B-external-arm64-16k-kvm",
    "mode": "dry-run-harness",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "base_image": base_image,
    "accel_verified": True,
    "kvm_verified": True,
    "host_page_size": mock_doctor["page_size_bytes"],
    "pac_profile": mock_doctor["pac_profile"],
    "cntfrq_hz": mock_doctor["cntfrq_hz"],
    "boot_seconds": 18.4,
    "cow_clone_seconds": 0.42,
    "timer_drift_pct": timer_drift_pct,
    "unhandled_msr_traps": unhandled_msr_traps,
    "kernel_panics": kernel_panics,
    "guest_uname": "arm64",
    "guest_sw_vers": "ProductName: macOS 27.2.1 (dry-run-harness mock)",
    "guest_workloads": {
        "cargo": {"executed": True, "version": "cargo 1.85.0 (mock)", "passed": True},
        "bun": {"executed": True, "version": "1.2.0 (mock)", "passed": True},
        "codesign": {"executed": True, "passed": True},
    },
    "exit_code_parity": {
        "true_exit": 0,
        "false_exit": 1,
        "exit42_exit": 42,
        "passed": True,
    },
    "base_image_immutable": True,
    "orphan_qemu_pids": 0,
    "tcg_baseline": {
        "attempted": True,
        "passed": True,
        "counts_as_kvm_verification": False,
    },
    "artifact_handoff": {
        "source": artifact_source,
        "receipt_verified": artifact_summary["receipt_verified"],
        "files_verified": artifact_summary["files_verified"],
    },
    "phases": [
        {
            "id": "stage_0_preflight",
            "status": "PASS",
            "details": "Mock host-doctor --json verified page_size_bytes=16384 and kvm_accessible=true.",
        },
        {
            "id": "stage_1_tcg_baseline",
            "status": "PASS",
            "details": "Mock TCG smoke baseline completed (diagnostic only; does not satisfy KVM gate).",
        },
        {
            "id": "stage_2_kvm_gate",
            "status": "PASS",
            "details": f"Mock KVM boot=18.4s, cow_clone=0.42s, panics=0, msr_traps=0, timer_drift_pct={timer_drift_pct}%.",
        },
        {
            "id": "stage_3_guest_workload",
            "status": "PASS",
            "details": "Mock guest uname=arm64, sw_vers, cargo/bun/codesign, and exit-code parity (0/1/42) passed.",
        },
        {
            "id": "stage_4_cleanup_immutability",
            "status": "PASS",
            "details": "Mock destroy completed, orphan_qemu_pids=0, base_image_immutable=true.",
        },
    ],
    "verdict": "PASS",
}

with open(out_abs, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")
PY

  validate_report_schema "${out_abs}" "dry-run-harness"
  log_info "Dry-run harness self-test PASSED. Report written to: ${out_abs}"
}

# Execute Tier B remotely on an external 16 KiB ARM64 Linux KVM machine via SSH.
run_remote_over_ssh() {
  local out_abs="$1"
  local remote_dir="/tmp/arm-mac-kvm-tier-b-$$"
  local remote_report="${remote_dir}/tier-b-kvm-report.json"

  if ! command -v ssh >/dev/null 2>&1 || ! command -v scp >/dev/null 2>&1; then
    log_error "Both 'ssh' and 'scp' are required for --host / ARM_MAC_KVM_TEST_HOST execution"
    exit "${EXIT_ERROR}"
  fi

  local local_artifact_dir=""
  if [[ -n "${FROM_GHA_ARTIFACT}" ]]; then
    local artifact_summary_json="${TEMP_WORK_DIR}/artifact-summary.json"
    prepare_gha_artifact "${FROM_GHA_ARTIFACT}" "${artifact_summary_json}"
    local_artifact_dir="${ARTIFACT_STAGING_DIR}"
  fi

  log_info "Staging Tier B harness on remote 16K ARM64 KVM host ${REMOTE_HOST} (${remote_dir})..."
  # shellcheck disable=SC2029
  ssh "${REMOTE_HOST}" "mkdir -p '${remote_dir}'"
  scp -q "${SCRIPT_DIR}/ci-tier-b-kvm-e2e.sh" "${REMOTE_HOST}:${remote_dir}/ci-tier-b-kvm-e2e.sh"

  local -a remote_args=(
    "--base-image" "${BASE_IMAGE}"
    "--out" "${remote_report}"
  )

  if [[ -n "${local_artifact_dir}" ]]; then
    log_info "Uploading verified Tier A host-stack artifact directory to ${REMOTE_HOST}..."
    scp -qr "${local_artifact_dir}" "${REMOTE_HOST}:${remote_dir}/host-stack-artifact"
    remote_args+=("--from-gha-artifact" "${remote_dir}/host-stack-artifact")
  fi

  local remote_cmd="chmod +x '${remote_dir}/ci-tier-b-kvm-e2e.sh' && ARM_MAC_KVM_TEST_HOST='' bash '${remote_dir}/ci-tier-b-kvm-e2e.sh'"
  local arg
  for arg in "${remote_args[@]}"; do
    remote_cmd+=" $(printf '%q' "${arg}")"
  done

  local rc=0
  # shellcheck disable=SC2029
  ssh "${REMOTE_HOST}" "${remote_cmd}" || rc=$?

  local out_dir
  out_dir="$(dirname "${out_abs}")"
  mkdir -p "${out_dir}"
  # shellcheck disable=SC2029
  if ssh "${REMOTE_HOST}" "test -f '${remote_report}'"; then
    scp -q "${REMOTE_HOST}:${remote_report}" "${out_abs}"
    log_info "Fetched remote Tier B report to ${out_abs}"
  fi

  # shellcheck disable=SC2029
  ssh "${REMOTE_HOST}" "rm -rf '${remote_dir}'" || true

  if [[ "${rc}" -ne 0 ]]; then
    log_error "Remote Tier B verification on ${REMOTE_HOST} failed with exit code ${rc}"
    exit "${rc}"
  fi

  validate_report_schema "${out_abs}" "live-kvm"
  log_info "Remote Tier B verification PASSED on ${REMOTE_HOST}."
}

resolve_host_doctor_bin() {
  if command -v host-doctor >/dev/null 2>&1; then
    command -v host-doctor
    return 0
  fi
  if [[ -x "${REPO_ROOT}/target/release/host-doctor" ]]; then
    printf '%s\n' "${REPO_ROOT}/target/release/host-doctor"
    return 0
  fi
  if [[ -x "${REPO_ROOT}/target/debug/host-doctor" ]]; then
    printf '%s\n' "${REPO_ROOT}/target/debug/host-doctor"
    return 0
  fi
  return 1
}

resolve_runner_cli_bin() {
  if command -v arm-mac-kvm >/dev/null 2>&1; then
    command -v arm-mac-kvm
    return 0
  fi
  if [[ -x "${REPO_ROOT}/target/release/arm-mac-kvm" ]]; then
    printf '%s\n' "${REPO_ROOT}/target/release/arm-mac-kvm"
    return 0
  fi
  if [[ -x "${REPO_ROOT}/target/debug/arm-mac-kvm" ]]; then
    printf '%s\n' "${REPO_ROOT}/target/debug/arm-mac-kvm"
    return 0
  fi
  return 1
}

sha256_path() {
  local target="$1"
  python3 - "${target}" <<'PY'
import hashlib
import sys

h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(1048576), b""):
        h.update(chunk)
print(h.hexdigest())
PY
}

# Full live Tier B execution on a local 16 KiB ARM64 Linux KVM host.
run_live_kvm() {
  local out_abs="$1"
  local out_dir
  out_dir="$(dirname "${out_abs}")"
  mkdir -p "${out_dir}"

  local artifact_summary_json="${TEMP_WORK_DIR}/artifact-summary.json"
  local artifact_source="local-host-binaries"
  if [[ -n "${FROM_GHA_ARTIFACT}" ]]; then
    artifact_source="${FROM_GHA_ARTIFACT}"
    prepare_gha_artifact "${FROM_GHA_ARTIFACT}" "${artifact_summary_json}"
  else
    printf '{"receipt_verified": false, "files_verified": 0}\n' > "${artifact_summary_json}"
  fi

  local doctor_bin=""
  local cli_bin=""
  doctor_bin="$(resolve_host_doctor_bin || true)"
  cli_bin="$(resolve_runner_cli_bin || true)"

  if [[ -z "${doctor_bin}" ]]; then
    log_error "host-doctor binary not found in PATH or target/{release,debug}"
    exit "${EXIT_ERROR}"
  fi
  if [[ -z "${cli_bin}" ]]; then
    log_error "arm-mac-kvm CLI binary not found in PATH or target/{release,debug}"
    exit "${EXIT_ERROR}"
  fi

  # Stage 0: Preflight via host-doctor --json
  log_info "Stage 0: Running host-doctor --json preflight..."
  local doctor_json_file="${TEMP_WORK_DIR}/host-doctor.json"
  "${doctor_bin}" --json > "${doctor_json_file}" || true

  local preflight_vals
  preflight_vals="$(python3 - "${doctor_json_file}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)

page_size = d.get("page_size_bytes")
kvm_ok = bool(d.get("kvm_accessible"))
pac = d.get("pac_profile") or "unknown"
cntfrq = d.get("cntfrq_hz") or 0
print(f"{page_size or 0}|{1 if kvm_ok else 0}|{pac}|{cntfrq}")
PY
)"

  local host_page_size kvm_accessible pac_profile cntfrq_hz
  IFS='|' read -r host_page_size kvm_accessible pac_profile cntfrq_hz <<< "${preflight_vals}"

  if [[ "${host_page_size}" -ne 16384 ]]; then
    log_error "Stage 0 BLOCKED: Host page size is ${host_page_size} bytes (expected 16384)."
    exit "${EXIT_TCG_REJECTED}"
  fi

  if [[ "${kvm_accessible}" -ne 1 || ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    log_error "Stage 0 BLOCKED (IS-5): /dev/kvm R/W access unavailable; TCG-only execution CANNOT satisfy Tier B KVM verification!"
    exit "${EXIT_TCG_REJECTED}"
  fi
  log_info "Stage 0 PASS: page_size=${host_page_size}, /dev/kvm R/W=ok, pac_profile=${pac_profile}, cntfrq_hz=${cntfrq_hz}"

  local -a qemu_args=()
  if [[ -n "${QEMU_BIN_OVERRIDE}" ]]; then
    qemu_args=("--qemu-bin" "${QEMU_BIN_OVERRIDE}")
  fi

  # Stage 1: TCG baseline smoke check (diagnostic only; never satisfies KVM gate)
  local run_suffix="$$"
  local tcg_vm="tierb-tcg-${run_suffix}"
  local tcg_passed=0
  log_info "Stage 1: Running TCG baseline smoke check (${tcg_vm}, diagnostic only)..."
  if "${cli_bin}" up --image "${BASE_IMAGE}" --name "${tcg_vm}" --accel tcg --state-dir "${STATE_DIR}" "${qemu_args[@]}" \
    && "${cli_bin}" wait-ready "${tcg_vm}" --state-dir "${STATE_DIR}" --timeout 180; then
    tcg_passed=1
    log_info "Stage 1 PASS: TCG baseline reached ready state (diagnostic only)."
  else
    log_info "Stage 1 WARN: TCG baseline did not complete cleanly; proceeding to mandatory Stage 2 KVM gate."
  fi
  "${cli_bin}" destroy "${tcg_vm}" --force --state-dir "${STATE_DIR}" >/dev/null 2>&1 || true

  # Locate base image disk to verify CoW immutability across Stage 2..4
  local base_disk_path=""
  if [[ -f "${STATE_DIR}/images/${BASE_IMAGE}/disk.img" ]]; then
    base_disk_path="${STATE_DIR}/images/${BASE_IMAGE}/disk.img"
  elif [[ -f "${STATE_DIR}/images/${BASE_IMAGE}/disk.qcow2" ]]; then
    base_disk_path="${STATE_DIR}/images/${BASE_IMAGE}/disk.qcow2"
  fi
  local base_sha_before=""
  if [[ -n "${base_disk_path}" ]]; then
    base_sha_before="$(sha256_path "${base_disk_path}")"
  fi

  # Stage 2: Mandatory KVM Gate
  local kvm_vm="tierb-kvm-${run_suffix}"
  local dmesg_before="${TEMP_WORK_DIR}/dmesg-before.log"
  local dmesg_after="${TEMP_WORK_DIR}/dmesg-after.log"
  dmesg > "${dmesg_before}" 2>/dev/null || true

  log_info "Stage 2: Launching KVM instance ${kvm_vm} (--accel kvm)..."
  local t_up_start t_up_end t_ready_end
  t_up_start="$(python3 -c 'import time; print(time.monotonic())')"
  "${cli_bin}" up --image "${BASE_IMAGE}" --name "${kvm_vm}" --accel kvm --state-dir "${STATE_DIR}" "${qemu_args[@]}"
  t_up_end="$(python3 -c 'import time; print(time.monotonic())')"

  "${cli_bin}" wait-ready "${kvm_vm}" --state-dir "${STATE_DIR}" --timeout 180
  t_ready_end="$(python3 -c 'import time; print(time.monotonic())')"

  local cow_clone_seconds boot_seconds
  cow_clone_seconds="$(python3 -c "print(round(${t_up_end} - ${t_up_start}, 3))")"
  boot_seconds="$(python3 -c "print(round(${t_ready_end} - ${t_up_start}, 3))")"
  log_info "Stage 2: KVM VM ready in ${boot_seconds}s (CoW clone + up: ${cow_clone_seconds}s)."

  # Scan console log and dmesg delta for panics and unhandled ESR_EL2 MSR traps
  dmesg > "${dmesg_after}" 2>/dev/null || true
  local instance_dir="${STATE_DIR}/instances/${kvm_vm}"
  local console_log=""
  if [[ -f "${instance_dir}/console.log" ]]; then
    console_log="${instance_dir}/console.log"
  elif [[ -f "${instance_dir}/serial.log" ]]; then
    console_log="${instance_dir}/serial.log"
  fi

  local trap_counts
  trap_counts="$(python3 - "${dmesg_before}" "${dmesg_after}" "${console_log}" <<'PY'
import os
import re
import sys

before_p, after_p, console_p = sys.argv[1:4]

def read_text(p: str) -> str:
    if not p or not os.path.isfile(p):
        return ""
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()

before_lines = read_text(before_p).splitlines()
after_lines = read_text(after_p).splitlines()
delta_dmesg = "\n".join(after_lines[len(before_lines):]) if len(after_lines) >= len(before_lines) else "\n".join(after_lines)
console_text = read_text(console_p)

panic_re = re.compile(r"panic\(cpu|Debugger called:")
msr_re = re.compile(r"kvm-arm64:\s+unhandled S3_|Unsupported guest sys_reg access")

panics = len(panic_re.findall(console_text))
msr_traps = len(msr_re.findall(delta_dmesg)) + len(msr_re.findall(console_text))
print(f"{panics}|{msr_traps}")
PY
)"
  local kernel_panics unhandled_msr_traps
  IFS='|' read -r kernel_panics unhandled_msr_traps <<< "${trap_counts}"

  # 60-second CNTFRQ_EL0 wall-clock drift check
  log_info "Stage 2: Measuring 60-second CNTFRQ_EL0 wall-clock drift..."
  local host_t0 guest_t0 host_t1 guest_t1
  host_t0="$(python3 -c 'import time; print(time.time())')"
  guest_t0="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- python3 -c 'import time; print(time.time())' 2>/dev/null || "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- date +%s)"
  sleep 60
  host_t1="$(python3 -c 'import time; print(time.time())')"
  guest_t1="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- python3 -c 'import time; print(time.time())' 2>/dev/null || "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- date +%s)"

  local timer_drift_pct
  timer_drift_pct="$(python3 - "${host_t0}" "${host_t1}" "${guest_t0}" "${guest_t1}" <<'PY'
import sys

ht0, ht1, gt0, gt1 = [float(x.strip()) for x in sys.argv[1:5]]
h_elapsed = max(ht1 - ht0, 0.001)
g_elapsed = gt1 - gt0
drift = abs(g_elapsed - h_elapsed) / h_elapsed * 100.0
print(f"{drift:.4f}")
PY
)"
  log_info "Stage 2: panics=${kernel_panics}, unhandled_msr_traps=${unhandled_msr_traps}, timer_drift_pct=${timer_drift_pct}%"

  # Stage 3: Guest workload & exit-code parity
  log_info "Stage 3: Running guest workload and exit-code parity checks..."
  local guest_uname guest_sw_vers cargo_ver bun_ver codesign_ok
  guest_uname="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- uname -m | tr -d '\r\n')"
  guest_sw_vers="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- sw_vers | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
  cargo_ver="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- sh -c 'cargo --version || true' | tr -d '\r\n')"
  bun_ver="$("${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- sh -c 'bun --version || true' | tr -d '\r\n')"
  codesign_ok=0
  # shellcheck disable=SC2016
  if "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- sh -c 'tmp=$(mktemp) && cp /bin/echo "$tmp" && codesign --force --sign - "$tmp" && rm -f "$tmp"' >/dev/null 2>&1; then
    codesign_ok=1
  fi

  local true_exit=0 false_exit=0 exit42_exit=0
  "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- true || true_exit=$?
  "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- false || false_exit=$?
  "${cli_bin}" exec "${kvm_vm}" --state-dir "${STATE_DIR}" -- sh -c 'exit 42' || exit42_exit=$?

  # Stage 4: CoW Immutability & Cleanup
  log_info "Stage 4: Destroying ${kvm_vm} and verifying CoW base image immutability..."
  "${cli_bin}" destroy "${kvm_vm}" --state-dir "${STATE_DIR}"

  local orphan_qemu_pids
  orphan_qemu_pids="$(pgrep -f "qemu-system-aarch64.*${kvm_vm}" 2>/dev/null | wc -l | tr -d '[:space:]' || printf '0')"

  local base_image_immutable=1
  if [[ -n "${base_disk_path}" && -n "${base_sha_before}" ]]; then
    local base_sha_after
    base_sha_after="$(sha256_path "${base_disk_path}")"
    if [[ "${base_sha_before}" != "${base_sha_after}" ]]; then
      base_image_immutable=0
    fi
  fi

  # Emit tier-b-kvm-report.json and evaluate overall verdict
  python3 - \
    "${out_abs}" \
    "${BASE_IMAGE}" \
    "${host_page_size}" \
    "${pac_profile}" \
    "${cntfrq_hz}" \
    "${boot_seconds}" \
    "${cow_clone_seconds}" \
    "${timer_drift_pct}" \
    "${unhandled_msr_traps}" \
    "${kernel_panics}" \
    "${guest_uname}" \
    "${guest_sw_vers}" \
    "${cargo_ver}" \
    "${bun_ver}" \
    "${codesign_ok}" \
    "${true_exit}" \
    "${false_exit}" \
    "${exit42_exit}" \
    "${base_image_immutable}" \
    "${orphan_qemu_pids}" \
    "${tcg_passed}" \
    "${artifact_summary_json}" \
    "${artifact_source}" <<'PY'
import datetime
import json
import sys

(
    out_abs,
    base_image,
    host_page_size_s,
    pac_profile,
    cntfrq_hz_s,
    boot_seconds_s,
    cow_clone_seconds_s,
    timer_drift_pct_s,
    unhandled_msr_traps_s,
    kernel_panics_s,
    guest_uname,
    guest_sw_vers,
    cargo_ver,
    bun_ver,
    codesign_ok_s,
    true_exit_s,
    false_exit_s,
    exit42_exit_s,
    base_immutable_s,
    orphan_pids_s,
    tcg_passed_s,
    artifact_summary_path,
    artifact_source,
) = sys.argv[1:24]

with open(artifact_summary_path, "r", encoding="utf-8") as fh:
    artifact_summary = json.load(fh)

host_page_size = int(host_page_size_s)
cntfrq_hz = int(cntfrq_hz_s)
boot_seconds = float(boot_seconds_s)
cow_clone_seconds = float(cow_clone_seconds_s)
timer_drift_pct = float(timer_drift_pct_s)
unhandled_msr_traps = int(unhandled_msr_traps_s)
kernel_panics = int(kernel_panics_s)
codesign_ok = codesign_ok_s == "1"
true_exit = int(true_exit_s)
false_exit = int(false_exit_s)
exit42_exit = int(exit42_exit_s)
base_image_immutable = base_immutable_s == "1"
orphan_qemu_pids = int(orphan_pids_s)
tcg_passed = tcg_passed_s == "1"

parity_passed = (true_exit == 0 and false_exit == 1 and exit42_exit == 42)
kvm_gate_ok = (
    host_page_size == 16384
    and unhandled_msr_traps == 0
    and kernel_panics == 0
    and timer_drift_pct < 1.0
    and guest_uname == "arm64"
    and parity_passed
    and base_image_immutable
    and orphan_qemu_pids == 0
)

report = {
    "schema_version": 1,
    "tier": "B-external-arm64-16k-kvm",
    "mode": "live-kvm",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "base_image": base_image,
    "accel_verified": kvm_gate_ok,
    "kvm_verified": kvm_gate_ok,
    "host_page_size": host_page_size,
    "pac_profile": pac_profile,
    "cntfrq_hz": cntfrq_hz,
    "boot_seconds": boot_seconds,
    "cow_clone_seconds": cow_clone_seconds,
    "timer_drift_pct": timer_drift_pct,
    "unhandled_msr_traps": unhandled_msr_traps,
    "kernel_panics": kernel_panics,
    "guest_uname": guest_uname,
    "guest_sw_vers": guest_sw_vers,
    "guest_workloads": {
        "cargo": {"executed": True, "version": cargo_ver, "passed": bool(cargo_ver)},
        "bun": {"executed": True, "version": bun_ver, "passed": bool(bun_ver)},
        "codesign": {"executed": True, "passed": codesign_ok},
    },
    "exit_code_parity": {
        "true_exit": true_exit,
        "false_exit": false_exit,
        "exit42_exit": exit42_exit,
        "passed": parity_passed,
    },
    "base_image_immutable": base_image_immutable,
    "orphan_qemu_pids": orphan_qemu_pids,
    "tcg_baseline": {
        "attempted": True,
        "passed": tcg_passed,
        "counts_as_kvm_verification": False,
    },
    "artifact_handoff": {
        "source": artifact_source,
        "receipt_verified": bool(artifact_summary.get("receipt_verified", False)),
        "files_verified": int(artifact_summary.get("files_verified", 0)),
    },
    "phases": [
        {
            "id": "stage_0_preflight",
            "status": "PASS",
            "details": f"host-doctor verified page_size={host_page_size}, /dev/kvm R/W, pac_profile={pac_profile}.",
        },
        {
            "id": "stage_1_tcg_baseline",
            "status": "PASS" if tcg_passed else "WARN",
            "details": "TCG smoke baseline completed (diagnostic only; does not satisfy KVM gate).",
        },
        {
            "id": "stage_2_kvm_gate",
            "status": "PASS" if (unhandled_msr_traps == 0 and kernel_panics == 0 and timer_drift_pct < 1.0) else "FAIL",
            "details": f"KVM boot={boot_seconds}s, cow_clone={cow_clone_seconds}s, panics={kernel_panics}, msr_traps={unhandled_msr_traps}, drift={timer_drift_pct}%.",
        },
        {
            "id": "stage_3_guest_workload",
            "status": "PASS" if (guest_uname == "arm64" and parity_passed) else "FAIL",
            "details": f"uname={guest_uname}, parity={parity_passed}, cargo={bool(cargo_ver)}, bun={bool(bun_ver)}, codesign={codesign_ok}.",
        },
        {
            "id": "stage_4_cleanup_immutability",
            "status": "PASS" if (base_image_immutable and orphan_qemu_pids == 0) else "FAIL",
            "details": f"base_image_immutable={base_image_immutable}, orphan_qemu_pids={orphan_qemu_pids}.",
        },
    ],
    "verdict": "PASS" if kvm_gate_ok else "FAIL",
}

with open(out_abs, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")

if not kvm_gate_ok:
    sys.exit(1)
PY

  validate_report_schema "${out_abs}" "live-kvm"
  log_info "Live Tier B KVM verification PASSED. Report written to: ${out_abs}"
}

main() {
  parse_args "$@"
  TEMP_WORK_DIR="$(mktemp -d)"

  local out_abs
  out_abs="$(resolve_out_path)"

  if [[ "${SIMULATE_TCG_ONLY}" -eq 1 ]]; then
    run_simulate_tcg_only "${out_abs}"
  fi

  if [[ "${DRY_RUN_HARNESS}" -eq 1 ]]; then
    run_dry_run_harness "${out_abs}"
    exit "${EXIT_OK}"
  fi

  if [[ -n "${REMOTE_HOST}" ]]; then
    run_remote_over_ssh "${out_abs}"
    exit "${EXIT_OK}"
  fi

  run_live_kvm "${out_abs}"
}

main "$@"
