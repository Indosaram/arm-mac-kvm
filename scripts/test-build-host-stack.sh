#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verification test suite for scripts/build-host-stack.sh.
# Validates dry-run JSON plan, pinned commit SHAs, kernel/QEMU flags,
# patch validation, no-sudo/no-deb guardrails, and exit-code-2 error paths.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_SCRIPT="${SCRIPT_DIR}/build-host-stack.sh"
MANIFEST_PATH="${REPO_ROOT}/manifests/upstreams.toml"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$1"
}

# 1. Verify dry-run JSON plan for --component all
dry_run_json="$(bash "$BUILD_SCRIPT" --dry-run --component all)"

python3 - "$MANIFEST_PATH" "$dry_run_json" <<'PY'
import json
import sys
import tomllib

manifest_path, raw_json = sys.argv[1:3]
with open(manifest_path, "rb") as fh:
    manifest = tomllib.load(fh)["upstream"]

plan = json.loads(raw_json)

assert plan["mode"] == "dry-run", f"Unexpected mode: {plan.get('mode')}"
assert plan["selected_component"] == "all"
assert plan["build_receipt"] == "out/host-stack/build-receipt.json", (
    f"Unexpected build_receipt: {plan.get('build_receipt')}"
)
assert plan["requires_sudo"] is False, "requires_sudo must be False"
assert plan["deb_packaging"] is False, "deb_packaging must be False"

expected_shas = {
    "linux": manifest["linux"]["commit"],
    "qemu_vmapple": manifest["qemu_vmapple"]["commit"],
    "ambrosia": manifest["ambrosia"]["commit"],
    "reims_vgpu": manifest["reims_vgpu"]["commit"],
}
for key, sha in expected_shas.items():
    assert len(sha) == 40, f"Manifest commit for {key} is not 40 chars"
    assert plan["pinned_commits"].get(key) == sha, (
        f"Pinned commit mismatch for {key}: {plan['pinned_commits'].get(key)} != {sha}"
    )

comps = plan["components"]
assert set(comps.keys()) == {"linux", "qemu", "ambrosia", "reims-restore"}

linux_cfg = set(comps["linux"]["kernel_config"])
for required_sym in (
    "CONFIG_ARM64_16K_PAGES=y",
    "CONFIG_KVM=y",
    "CONFIG_VFIO=y",
    "CONFIG_VIRTIO=y",
):
    assert required_sym in linux_cfg, f"Missing kernel config symbol: {required_sym}"
assert comps["linux"]["commit"] == expected_shas["linux"]

qemu_flags = comps["qemu"]["configure_flags"]
for required_flag in (
    "--target-list=aarch64-softmmu",
    "--disable-vulkan",
    "--disable-gtk",
    "--disable-sdl",
):
    assert required_flag in qemu_flags, f"Missing QEMU configure flag: {required_flag}"
assert comps["qemu"]["commit"] == expected_shas["qemu_vmapple"]

assert comps["ambrosia"]["commit"] == expected_shas["ambrosia"]
assert comps["reims-restore"]["commit"] == expected_shas["reims_vgpu"]
PY
pass "dry-run --component all emits valid JSON with all 4 pinned SHAs, 16K kernel flags, headless QEMU flags, and build-receipt.json path"

# 2. Verify individual component plans and custom --out-dir
for comp in linux qemu ambrosia reims-restore; do
  comp_json="$(bash "$BUILD_SCRIPT" --dry-run --component "$comp" --out-dir /tmp/custom-host-stack)"
  python3 - "$comp" "$comp_json" <<'PY'
import json
import sys

comp, raw_json = sys.argv[1:3]
plan = json.loads(raw_json)
assert plan["selected_component"] == comp
assert list(plan["components"].keys()) == [comp]
assert plan["build_receipt"] == "/tmp/custom-host-stack/build-receipt.json"
PY
done
pass "individual --component plans (linux, qemu, ambrosia, reims-restore) and --out-dir work"

# 3. Verify --check-patches exits 0 cleanly
bash "$BUILD_SCRIPT" --check-patches >/dev/null
pass "--check-patches succeeds"

# 4. Verify invalid component returns exit code 2 with usage message
set +e
invalid_err="$(bash "$BUILD_SCRIPT" --dry-run --component invalid 2>&1 >/dev/null)"
invalid_rc=$?
set -e
if [[ "$invalid_rc" -ne 2 ]]; then
  fail "Expected exit code 2 for invalid component, got ${invalid_rc}"
fi
if [[ "$invalid_err" != *"Usage:"* ]]; then
  fail "Expected usage message on stderr for invalid component, got: ${invalid_err}"
fi
pass "invalid --component returns exit code 2 with usage message"

# 5. Verify no sudo or .deb packaging invocations in build-host-stack.sh
if grep -En '(^|[[:space:];|&])sudo([[:space:]]|$)' "$BUILD_SCRIPT" | grep -vE '^[0-9]+:[[:space:]]*#' >/dev/null; then
  fail "build-host-stack.sh must not invoke sudo"
fi
if grep -En '(dpkg-deb|bindeb-pkg|deb-pkg)' "$BUILD_SCRIPT" | grep -vE '^[0-9]+:[[:space:]]*#' >/dev/null; then
  fail "build-host-stack.sh must not invoke .deb packaging"
fi
pass "static guardrail verified: zero sudo and zero .deb packaging"

printf 'All build-host-stack tests passed.\n'
