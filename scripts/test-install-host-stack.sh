#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Verification test suite for scripts/install-host-stack.sh.
# Validates dry-run JSON output, synthetic tarball install with SHA256SUMS and
# INSTALL_RECEIPT.json, fail-closed 1-byte tamper rejection, idempotent
# reinstall, and CLI usage error handling.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SCRIPT="${SCRIPT_DIR}/install-host-stack.sh"

TEST_TMPDIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TEST_TMPDIR}"
}
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$1"
}

compute_sha256sums() {
  local dir="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${dir}" && sha256sum \
      qemu/bin/qemu-system-aarch64 \
      ambrosia/ambrosia.bin \
      bin/arm-mac-kvm \
      bin/host-doctor \
      bin/arm-mac-xlate > SHA256SUMS)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "${dir}" && shasum -a 256 \
      qemu/bin/qemu-system-aarch64 \
      ambrosia/ambrosia.bin \
      bin/arm-mac-kvm \
      bin/host-doctor \
      bin/arm-mac-xlate > SHA256SUMS)
  else
    fail "Neither sha256sum nor shasum is available"
  fi
}

verify_sha256sums() {
  local dir="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${dir}" && sha256sum -c SHA256SUMS >/dev/null)
  else
    (cd "${dir}" && shasum -a 256 -c SHA256SUMS >/dev/null)
  fi
}

create_synthetic_tree() {
  local root="$1"
  local tag="${2:-v1}"
  mkdir -p "${root}/qemu/bin" "${root}/ambrosia" "${root}/bin"

  cat > "${root}/qemu/bin/qemu-system-aarch64" <<EOF
#!/usr/bin/env bash
echo "synthetic qemu-system-aarch64 ${tag}"
EOF
  cat > "${root}/bin/arm-mac-kvm" <<EOF
#!/usr/bin/env bash
echo "synthetic arm-mac-kvm ${tag}"
EOF
  cat > "${root}/bin/host-doctor" <<EOF
#!/usr/bin/env bash
echo '{"ok":true,"synthetic":"${tag}"}'
EOF
  cat > "${root}/bin/arm-mac-xlate" <<EOF
#!/usr/bin/env bash
echo "synthetic arm-mac-xlate ${tag}"
EOF
  printf 'SYNTHETIC_AMBROSIA_FIRMWARE_IMAGE_%s\n' "${tag}" > "${root}/ambrosia/ambrosia.bin"

  chmod +x \
    "${root}/qemu/bin/qemu-system-aarch64" \
    "${root}/bin/arm-mac-kvm" \
    "${root}/bin/host-doctor" \
    "${root}/bin/arm-mac-xlate"

  compute_sha256sums "${root}"
}

# 1. Test --dry-run --json output without mutating disk
DRY_PREFIX="${TEST_TMPDIR}/dry-run-prefix"
dry_json="$(bash "${INSTALL_SCRIPT}" --from-gh-run 123456789 --repo Indosaram/arm-mac-kvm --prefix "${DRY_PREFIX}" --dry-run --json)"

if [[ -e "${DRY_PREFIX}" ]]; then
  fail "--dry-run must not create target prefix ${DRY_PREFIX}"
fi

python3 - "${DRY_PREFIX}" "${dry_json}" <<'PY'
import json
import os
import sys

dry_prefix, raw = sys.argv[1:3]
plan = json.loads(raw)
assert plan["mode"] == "dry-run", f"Unexpected mode: {plan.get('mode')}"
assert plan["source_type"] == "gh-run", f"Unexpected source_type: {plan.get('source_type')}"
assert plan["source"] == "Indosaram/arm-mac-kvm@123456789:arm-mac-kvm-host-stack-arm64"
assert plan["prefix"] == os.path.abspath(dry_prefix)
expected_artifacts = [
    "qemu/bin/qemu-system-aarch64",
    "ambrosia/ambrosia.bin",
    "bin/arm-mac-kvm",
    "bin/host-doctor",
    "bin/arm-mac-xlate",
]
assert plan["required_artifacts"] == expected_artifacts, f"Artifacts mismatch: {plan['required_artifacts']}"
assert f"{os.path.abspath(dry_prefix)}/SHA256SUMS" in plan["generated_files"]
assert f"{os.path.abspath(dry_prefix)}/INSTALL_RECEIPT.json" in plan["generated_files"]
PY
pass "--dry-run --json emits valid JSON plan without mutating disk"

# 2. Create synthetic tarball with SHA256SUMS and install into temp prefix
SRC_V1="${TEST_TMPDIR}/src-v1"
create_synthetic_tree "${SRC_V1}" "v1"
TARBALL_V1="${TEST_TMPDIR}/arm-mac-kvm-host-stack-v1.tar.gz"
tar -czf "${TARBALL_V1}" -C "${SRC_V1}" .

INSTALL_PREFIX="${TEST_TMPDIR}/installed-stack"
install_json="$(bash "${INSTALL_SCRIPT}" --from-tarball "${TARBALL_V1}" --prefix "${INSTALL_PREFIX}" --skip-doctor --json)"

for rel in \
  qemu/bin/qemu-system-aarch64 \
  bin/arm-mac-kvm \
  bin/host-doctor \
  bin/arm-mac-xlate; do
  [[ -x "${INSTALL_PREFIX}/${rel}" ]] || fail "Missing or non-executable binary: ${rel}"
done
[[ -s "${INSTALL_PREFIX}/ambrosia/ambrosia.bin" ]] || fail "Missing or empty ambrosia/ambrosia.bin"
[[ -s "${INSTALL_PREFIX}/SHA256SUMS" ]] || fail "Missing SHA256SUMS in installed prefix"
[[ -s "${INSTALL_PREFIX}/INSTALL_RECEIPT.json" ]] || fail "Missing INSTALL_RECEIPT.json in installed prefix"

verify_sha256sums "${INSTALL_PREFIX}" || fail "Installed SHA256SUMS verification failed"

python3 - "${INSTALL_PREFIX}" "${install_json}" <<'PY'
import hashlib
import json
import os
import sys

prefix, stdout_json = sys.argv[1:3]
receipt_path = os.path.join(prefix, "INSTALL_RECEIPT.json")
with open(receipt_path, "r", encoding="utf-8") as fh:
    receipt = json.load(fh)

stdout_receipt = json.loads(stdout_json)
assert receipt == stdout_receipt, "stdout --json does not match INSTALL_RECEIPT.json"
assert receipt["schema_version"] == 1
assert receipt["source_type"] == "tarball"
assert receipt["checksum_verified"] is True
assert receipt["prefix"] == os.path.abspath(prefix)
assert len(receipt["artifacts"]) == 5

for item in receipt["artifacts"]:
    fpath = os.path.join(prefix, item["path"])
    assert os.path.isfile(fpath), f"Missing artifact file {fpath}"
    digest = hashlib.sha256(open(fpath, "rb").read()).hexdigest()
    assert digest == item["sha256"], f"SHA mismatch for {item['path']}"
PY

# Verify no staging or backup directories were left behind
if compgen -G "${INSTALL_PREFIX}.staging.*" >/dev/null || compgen -G "${INSTALL_PREFIX}.backup.*" >/dev/null; then
  fail "Leftover staging or backup directory detected after install"
fi
pass "synthetic tarball install verified all 5 artifacts, SHA256SUMS, and INSTALL_RECEIPT.json"

# 3. Negative test: tamper 1 byte in a binary inside a synthetic tarball with SHA256SUMS
SRC_TAMPER="${TEST_TMPDIR}/src-tampered"
create_synthetic_tree "${SRC_TAMPER}" "tamper"

# Flip 1 byte in bin/arm-mac-xlate without updating SHA256SUMS
python3 - "${SRC_TAMPER}/bin/arm-mac-xlate" <<'PY'
import sys

path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-1] ^= 0x01
with open(path, "wb") as fh:
    fh.write(data)
PY

TARBALL_TAMPER="${TEST_TMPDIR}/arm-mac-kvm-host-stack-tampered.tar.gz"
tar -czf "${TARBALL_TAMPER}" -C "${SRC_TAMPER}" .

TAMPER_PREFIX="${TEST_TMPDIR}/tamper-prefix"
set +e
tamper_err="$(bash "${INSTALL_SCRIPT}" --from-tarball "${TARBALL_TAMPER}" --prefix "${TAMPER_PREFIX}" --skip-doctor 2>&1 >/dev/null)"
tamper_rc=$?
set -e

if [[ "${tamper_rc}" -eq 0 ]]; then
  fail "Expected non-zero exit code for 1-byte tampered tarball, got 0"
fi
if [[ -e "${TAMPER_PREFIX}" ]]; then
  fail "Tampered install must not create target prefix ${TAMPER_PREFIX}"
fi
if compgen -G "${TAMPER_PREFIX}.staging.*" >/dev/null; then
  fail "Tampered install left staging directory behind"
fi
if [[ "${tamper_err}" != *"checksum"* && "${tamper_err}" != *"SHA-256"* ]]; then
  fail "Expected checksum failure message on stderr, got: ${tamper_err}"
fi
pass "negative test: 1-byte tampered binary fails closed with non-zero exit and no partial install"

# 4. Idempotent reinstall test into existing prefix (using --from-dir with updated payload)
SRC_V2="${TEST_TMPDIR}/src-v2"
create_synthetic_tree "${SRC_V2}" "v2"

bash "${INSTALL_SCRIPT}" --from-dir "${SRC_V2}" --prefix "${INSTALL_PREFIX}" --skip-doctor >/dev/null

verify_sha256sums "${INSTALL_PREFIX}" || fail "Reinstalled SHA256SUMS verification failed"
reinstall_out="$("${INSTALL_PREFIX}/bin/arm-mac-kvm")"
if [[ "${reinstall_out}" != *"v2"* ]]; then
  fail "Idempotent reinstall did not update binary payload (got: ${reinstall_out})"
fi
if compgen -G "${INSTALL_PREFIX}.staging.*" >/dev/null || compgen -G "${INSTALL_PREFIX}.backup.*" >/dev/null; then
  fail "Leftover staging or backup directory detected after idempotent reinstall"
fi
pass "idempotent reinstall into existing prefix succeeded cleanly"

# 5. CLI argument validation returns exit code 2
set +e
usage_err="$(bash "${INSTALL_SCRIPT}" --prefix "${INSTALL_PREFIX}" 2>&1 >/dev/null)"
usage_rc=$?
set -e
if [[ "${usage_rc}" -ne 2 ]]; then
  fail "Expected exit code 2 when source is omitted, got ${usage_rc}"
fi
if [[ "${usage_err}" != *"Usage:"* ]]; then
  fail "Expected usage text on stderr, got: ${usage_err}"
fi
pass "missing source argument returns exit code 2 with usage text"

printf 'All install-host-stack tests passed.\n'
