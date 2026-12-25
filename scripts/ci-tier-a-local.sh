#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Local mirror of Tier A ARM64 CI checks (`tier-a-checks` in .github/workflows/ci.yml).
# Runs Rust format/clippy/test gates, repository hygiene, patchset verification,
# ShellCheck linting, build-host-stack dry-run, Tier B harness dry-run, and the negative
# TCG-only gate check (must exit 3).
#
# Enforces IS-5: explicitly reports `"tier": "A-gha-arm64-build-and-unit"` and
# `"kvm_verified": false` (Tier A NEVER verifies KVM).
# Keeps the worktree clean by exporting PRO_ALLOW_LOCAL_BUILD=1 and using a
# temporary CARGO_TARGET_DIR when CARGO_TARGET_DIR is unset.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_PATH="out/tier-a-report.json"
OUT_EXPLICIT=0
SIMULATE_LINT_FAIL=0
TEMP_WORK_DIR=""

usage() {
  cat <<'EOF'
Usage: scripts/ci-tier-a-local.sh [OPTIONS]

Local mirror of GitHub Actions Tier A checks (`tier-a-checks`).
Tier A NEVER verifies KVM (`"kvm_verified": false`).

Options:
  --out <path>          Output JSON report path (default: out/tier-a-report.json)
  --simulate-lint-fail  Negative QA gate: simulate a lint/format failure, print
                        diagnostic, and exit 1
  --help, -h            Show this help message and exit
EOF
}

die_usage() {
  printf 'ERROR: %s\n\n' "$1" >&2
  usage >&2
  exit 2
}

cleanup() {
  if [[ -n "${TEMP_WORK_DIR}" && -d "${TEMP_WORK_DIR}" ]]; then
    rm -rf "${TEMP_WORK_DIR}"
  fi
}
trap cleanup EXIT

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --out)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--out requires a file path"
        fi
        OUT_PATH="$2"
        OUT_EXPLICIT=1
        shift 2
        ;;
      --out=*)
        OUT_PATH="${1#*=}"
        if [[ -z "${OUT_PATH}" ]]; then
          die_usage "--out requires a file path"
        fi
        OUT_EXPLICIT=1
        shift
        ;;
      --simulate-lint-fail)
        SIMULATE_LINT_FAIL=1
        shift
        ;;
      --help|-h)
        usage
        exit 0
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

record_gate() {
  local gates_file="$1"
  local name="$2"
  local status="$3"
  local exit_code="$4"
  local note="$5"
  printf '%s\t%s\t%s\t%s\n' "${name}" "${status}" "${exit_code}" "${note}" >> "${gates_file}"
}

write_report() {
  local out_file="$1"
  local gates_file="$2"
  local verdict="$3"

  mkdir -p "$(dirname "${out_file}")"
  python3 - "${out_file}" "${gates_file}" "${verdict}" <<'PY'
import datetime
import json
import platform
import sys

out_file, gates_file, verdict = sys.argv[1:4]

gates = {}
with open(gates_file, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t", 3)
        name = parts[0]
        status = parts[1]
        exit_code = int(parts[2])
        note = parts[3] if len(parts) > 3 else ""
        gates[name] = {
            "status": status,
            "exit_code": exit_code,
            "note": note,
        }

report = {
    "schema_version": 1,
    "tier": "A-gha-arm64-build-and-unit",
    "kvm_verified": False,
    "runner": "local-mirror",
    "host_os": platform.system(),
    "host_arch": platform.machine(),
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "verdict": verdict,
    "gates": gates,
    "note": "Tier A local mirror verifies build, lint, unit/integration tests, hygiene, patches, and dry-run harnesses. It NEVER verifies KVM (IS-5).",
}

with open(out_file, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")
PY
}

run_simulated_lint_fail() {
  local out_file
  out_file="$(resolve_out_path)"
  local gates_file="${TEMP_WORK_DIR}/gates.tsv"
  : > "${gates_file}"

  printf '[tier-a-local] FAIL (simulated): lint/format gate violation triggered via --simulate-lint-fail\n' >&2
  printf '[tier-a-local] ERROR: Simulated cargo fmt / clippy failure — Tier A gate refuses to pass (exit 1).\n' >&2
  record_gate "${gates_file}" "cargo_fmt" "FAIL" "1" "simulated lint/format failure via --simulate-lint-fail"

  if [[ "${OUT_EXPLICIT}" -eq 1 ]]; then
    write_report "${out_file}" "${gates_file}" "FAIL"
    printf '[tier-a-local] Failure report written to: %s\n' "${out_file}" >&2
  fi
  exit 1
}

main() {
  parse_args "$@"

  TEMP_WORK_DIR="$(mktemp -d)"

  if [[ "${SIMULATE_LINT_FAIL}" -eq 1 ]]; then
    run_simulated_lint_fail
  fi

  export PRO_ALLOW_LOCAL_BUILD=1
  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="${TEMP_WORK_DIR}/cargo-target"
    export CARGO_TARGET_DIR
  fi

  local out_file
  out_file="$(resolve_out_path)"
  local gates_file="${TEMP_WORK_DIR}/gates.tsv"
  : > "${gates_file}"

  local overall_fail=0
  local rc=0

  cd "${REPO_ROOT}"

  # Gate 1: cargo fmt --all -- --check
  printf '[tier-a-local] [1/9] cargo fmt --all -- --check\n'
  set +e
  cargo fmt --all -- --check
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "cargo_fmt" "PASS" "0" "rustfmt clean"
  else
    printf '[tier-a-local] FAIL: cargo fmt --all -- --check exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "cargo_fmt" "FAIL" "${rc}" "rustfmt diff detected"
    overall_fail=1
  fi

  # Gate 2: cargo clippy --workspace --all-targets -- -D warnings
  printf '[tier-a-local] [2/9] cargo clippy --workspace --all-targets -- -D warnings\n'
  set +e
  cargo clippy --workspace --all-targets -- -D warnings
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "cargo_clippy" "PASS" "0" "clippy clean"
  else
    printf '[tier-a-local] FAIL: cargo clippy exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "cargo_clippy" "FAIL" "${rc}" "clippy warnings or errors"
    overall_fail=1
  fi

  # Gate 3: cargo test --workspace
  printf '[tier-a-local] [3/9] cargo test --workspace\n'
  set +e
  cargo test --workspace
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "cargo_test" "PASS" "0" "workspace tests passed"
  else
    printf '[tier-a-local] FAIL: cargo test exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "cargo_test" "FAIL" "${rc}" "workspace tests failed"
    overall_fail=1
  fi

  # Gate 4: scripts/check-hygiene.sh
  printf '[tier-a-local] [4/9] bash scripts/check-hygiene.sh\n'
  set +e
  bash scripts/check-hygiene.sh
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "check_hygiene" "PASS" "0" "hygiene audit passed"
  else
    printf '[tier-a-local] FAIL: scripts/check-hygiene.sh exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "check_hygiene" "FAIL" "${rc}" "hygiene audit failed"
    overall_fail=1
  fi

  # Gate 5: scripts/test-patches.sh --all
  printf '[tier-a-local] [5/9] bash scripts/test-patches.sh --all\n'
  set +e
  bash scripts/test-patches.sh --all
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "test_patches" "PASS" "0" "patchset audit passed"
  else
    printf '[tier-a-local] FAIL: scripts/test-patches.sh --all exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "test_patches" "FAIL" "${rc}" "patchset audit failed"
    overall_fail=1
  fi

  # Gate 6: shellcheck scripts/*.sh
  printf '[tier-a-local] [6/9] shellcheck scripts/*.sh\n'
  set +e
  shellcheck scripts/*.sh
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "shellcheck" "PASS" "0" "shellcheck clean"
  else
    printf '[tier-a-local] FAIL: shellcheck scripts/*.sh exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "shellcheck" "FAIL" "${rc}" "shellcheck findings"
    overall_fail=1
  fi

  # Gate 7: scripts/build-host-stack.sh --dry-run --component all (valid JSON)
  printf '[tier-a-local] [7/9] bash scripts/build-host-stack.sh --dry-run --component all\n'
  set +e
  bash scripts/build-host-stack.sh --dry-run --component all | python3 -m json.tool > /dev/null
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "build_host_stack_dry_run" "PASS" "0" "dry-run JSON valid"
  else
    printf '[tier-a-local] FAIL: build-host-stack.sh --dry-run exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "build_host_stack_dry_run" "FAIL" "${rc}" "dry-run JSON invalid or command failed"
    overall_fail=1
  fi

  # Gate 8: scripts/ci-tier-b-kvm-e2e.sh --dry-run-harness
  printf '[tier-a-local] [8/9] bash scripts/ci-tier-b-kvm-e2e.sh --dry-run-harness\n'
  set +e
  bash scripts/ci-tier-b-kvm-e2e.sh --dry-run-harness --out "${TEMP_WORK_DIR}/tier-b-dry-run.json"
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    record_gate "${gates_file}" "tier_b_dry_run_harness" "PASS" "0" "Tier B dry-run harness passed"
  else
    printf '[tier-a-local] FAIL: ci-tier-b-kvm-e2e.sh --dry-run-harness exited %d\n' "${rc}" >&2
    record_gate "${gates_file}" "tier_b_dry_run_harness" "FAIL" "${rc}" "Tier B dry-run harness failed"
    overall_fail=1
  fi

  # Gate 9: Negative gate check — --simulate-tcg-only must exit 3
  printf '[tier-a-local] [9/9] bash scripts/ci-tier-b-kvm-e2e.sh --simulate-tcg-only (expect exit 3)\n'
  set +e
  bash scripts/ci-tier-b-kvm-e2e.sh --simulate-tcg-only --out "${TEMP_WORK_DIR}/tier-b-tcg-rejected.json"
  rc=$?
  set -e
  if [[ "${rc}" -eq 3 ]]; then
    printf '[tier-a-local] OK: --simulate-tcg-only exited with expected code 3\n'
    record_gate "${gates_file}" "tier_b_negative_tcg_only_exit_3" "PASS" "3" "TCG-only correctly rejected with exit 3"
  else
    printf '[tier-a-local] FAIL: expected --simulate-tcg-only exit 3, got %d\n' "${rc}" >&2
    record_gate "${gates_file}" "tier_b_negative_tcg_only_exit_3" "FAIL" "${rc}" "expected exit 3, got ${rc}"
    overall_fail=1
  fi

  local verdict="PASS"
  if [[ "${overall_fail}" -ne 0 ]]; then
    verdict="FAIL"
  fi

  write_report "${out_file}" "${gates_file}" "${verdict}"
  printf '[tier-a-local] Report written to: %s (verdict=%s, kvm_verified=false)\n' "${out_file}" "${verdict}"

  if [[ "${overall_fail}" -ne 0 ]]; then
    exit 1
  fi
}

main "$@"
