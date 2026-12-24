#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Repository license, manifest pinning, and Apple-binary hygiene audit gate.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/check-hygiene.sh [--test-fixture-bad-magic] [--help]

Options:
  --test-fixture-bad-magic  Run the Apple Mach-O/Img4 magic scanner against a
                            temporary synthetic fixture and exit non-zero (1)
                            when the expected violation is detected.
  --help, -h                Show this help message.
EOF
}

scan_paths_for_apple_artifacts() {
  python3 - "$@" <<'PY'
import os
import re
import sys

# Apple Mach-O / Universal binary magic headers (big- and little-endian)
MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit LE (0xcffaedfe)",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit BE (0xfeedfacf)",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit LE (0xcefaedfe)",
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit BE (0xfeedface)",
    b"\xca\xfe\xba\xbe": "Mach-O Universal/Fat BE (0xcafebabe)",
    b"\xbe\xba\xfe\xca": "Mach-O Universal/Fat LE (0xbebafeca)",
    b"\xca\xfe\xba\xbf": "Mach-O Universal/Fat64 BE (0xcafebabf)",
}

# Apple Img4 ASN.1 IA5String or raw header signatures
IMG4_SIGNATURES = [
    (b"\x16\x04IM4P", "Img4 Payload (ASN.1 IM4P)"),
    (b"\x16\x04IM4M", "Img4 Manifest (ASN.1 IM4M)"),
    (b"\x16\x04IMG4", "Img4 Container (ASN.1 IMG4)"),
]

IMG4_PREFIXES = (b"IM4P", b"IM4M", b"IMG4")

FORBIDDEN_BASENAME_RE = re.compile(
    r"(?i)(\.ipsw$|^kernelcache|^dyld_shared_cache|^avpbooter|^iboot|^aux\.img$)"
)

# Real Apple ECID / hardware serial assignment leak patterns (ignoring obvious placeholders)
ECID_ASSIGN_RE = re.compile(
    r"(?i)\b(?:apple_)?ecid\b\s*[:=]\s*[\"']?(?:0x)?([0-9a-f]{12,16})[\"']?"
)
SERIAL_ASSIGN_RE = re.compile(
    r"(?i)\b(?:apple_serial|mlb_serial|hardware_serial)\b\s*[:=]\s*[\"']?([A-Z0-9]{10,12})[\"']?"
)

PLACEHOLDER_HEX_PATTERNS = {
    "0000000000000000",
    "1111111111111111",
    "deadbeefdeadbeef",
    "0123456789abcdef",
    "fedcba9876543210",
    "aaaaaaaaaaaaaaaa",
    "ffffffffffffffff",
}

violations = []

for path in sys.argv[1:]:
    if not os.path.isfile(path) or os.path.islink(path):
        continue

    base = os.path.basename(path)
    if FORBIDDEN_BASENAME_RE.search(base):
        violations.append(f"VIOLATION: Forbidden Apple artifact filename tracked: {path}")

    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        violations.append(f"VIOLATION: Unable to read {path}: {exc}")
        continue

    if len(head) >= 4:
        magic4 = head[:4]
        if magic4 in MACHO_MAGICS:
            violations.append(
                f"VIOLATION: Apple {MACHO_MAGICS[magic4]} magic header detected in {path}"
            )
        if magic4 in IMG4_PREFIXES:
            violations.append(
                f"VIOLATION: Apple Img4 ({magic4.decode('ascii')}) magic header detected in {path}"
            )

    for sig, label in IMG4_SIGNATURES:
        if sig in head:
            violations.append(f"VIOLATION: Apple {label} magic header detected in {path}")

    # Skip regex text leak scan on the hygiene script itself
    norm = path.replace("\\", "/")
    if norm.endswith("scripts/check-hygiene.sh"):
        continue

    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        continue

    for match in ECID_ASSIGN_RE.finditer(text):
        val = match.group(1).lower()
        if val not in PLACEHOLDER_HEX_PATTERNS and len(set(val)) > 2:
            violations.append(
                f"VIOLATION: Potential real Apple ECID leak ({match.group(0)}) in {path}"
            )

    for match in SERIAL_ASSIGN_RE.finditer(text):
        val = match.group(1).upper()
        if not val.startswith(("TEST", "DEMO", "MOCK", "XXXX", "0000")):
            violations.append(
                f"VIOLATION: Potential real Apple serial leak ({match.group(0)}) in {path}"
            )

if violations:
    for v in violations:
        print(v, file=sys.stderr)
    sys.exit(1)

sys.exit(0)
PY
}

run_test_fixture_bad_magic() {
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "${tmpdir}"' EXIT

  local macho_fixture="${tmpdir}/synthetic-macho.bin"
  local img4_fixture="${tmpdir}/synthetic-img4.bin"

  # Write synthetic 64-bit LE Mach-O magic (0xcffaedfe) and ASN.1 Img4 payload marker (IM4P)
  printf '\xcf\xfa\xed\xfe\x0c\x00\x00\x01\x00\x00\x00\x00' > "${macho_fixture}"
  printf '\x30\x80\x16\x04IM4P\x00\x00' > "${img4_fixture}"

  echo "[hygiene-test] Scanning synthetic Mach-O and Img4 fixtures in ${tmpdir}..."
  if scan_paths_for_apple_artifacts "${macho_fixture}" "${img4_fixture}"; then
    echo "ERROR: Expected Apple Mach-O/Img4 magic violation was NOT detected!" >&2
    exit 0
  else
    echo "[hygiene-test] Confirmed: scanner rejected synthetic Apple Mach-O/Img4 fixtures." >&2
    exit 1
  fi
}

check_upstreams_manifest() {
  local manifest="${REPO_ROOT}/manifests/upstreams.toml"
  if [[ ! -f "${manifest}" ]]; then
    echo "VIOLATION: Missing required manifest: manifests/upstreams.toml" >&2
    return 1
  fi

  python3 - "${manifest}" <<'PY'
import re
import sys
import tomllib

manifest_path = sys.argv[1]
with open(manifest_path, "rb") as fh:
    data = tomllib.load(fh)

upstreams = data.get("upstream")
if not isinstance(upstreams, dict) or not upstreams:
    print("VIOLATION: manifests/upstreams.toml has no [upstream.<name>] entries", file=sys.stderr)
    sys.exit(1)

sha_re = re.compile(r"^[0-9a-f]{40}$")
errors = []
for name, entry in upstreams.items():
    for field in ("url", "commit", "license", "boundary"):
        if not entry.get(field):
            errors.append(f"VIOLATION: upstream.{name} missing required field '{field}'")
    commit = str(entry.get("commit", ""))
    if not sha_re.match(commit):
        errors.append(
            f"VIOLATION: upstream.{name}.commit '{commit}' is not a 40-char lowercase hex SHA"
        )

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)

print(f"OK: manifests/upstreams.toml verified ({len(upstreams)} pinned upstreams, all 40-char SHAs)")
PY
}

check_crates_spdx() {
  local crates_dir="${REPO_ROOT}/crates"
  local count=0
  local failed=0

  if [[ ! -d "${crates_dir}" ]]; then
    echo "VIOLATION: Missing crates/ directory" >&2
    return 1
  fi

  while IFS= read -r -d '' rs_file; do
    count=$((count + 1))
    if ! grep -Fq "SPDX-License-Identifier: MIT OR Apache-2.0" < <(head -n 5 "${rs_file}"); then
      echo "VIOLATION: Missing 'SPDX-License-Identifier: MIT OR Apache-2.0' in ${rs_file#"${REPO_ROOT}/"}" >&2
      failed=1
    fi
  done < <(find "${crates_dir}" -type f -name '*.rs' -print0)

  if [[ "${count}" -eq 0 ]]; then
    echo "VIOLATION: No .rs files found under crates/" >&2
    return 1
  fi

  if [[ "${failed}" -ne 0 ]]; then
    return 1
  fi

  echo "OK: crates/ SPDX check passed (${count} Rust source files verified as MIT OR Apache-2.0)"
}

check_patches_spdx() {
  local patches_dir="${REPO_ROOT}/patches"
  local count=0
  local failed=0

  if [[ ! -d "${patches_dir}" ]]; then
    echo "OK: patches/ directory absent (0 .patch files to check)"
    return 0
  fi

  while IFS= read -r -d '' patch_file; do
    count=$((count + 1))
    if ! grep -Fq "SPDX-License-Identifier: GPL-2.0-only" "${patch_file}"; then
      echo "VIOLATION: Missing 'SPDX-License-Identifier: GPL-2.0-only' in ${patch_file#"${REPO_ROOT}/"}" >&2
      failed=1
    fi
  done < <(find "${patches_dir}" -type f -name '*.patch' -print0)

  if [[ "${failed}" -ne 0 ]]; then
    return 1
  fi

  echo "OK: patches/ SPDX check passed (${count} patch files verified as GPL-2.0-only)"
}

check_cargo_lock_licenses() {
  local lockfile="${REPO_ROOT}/Cargo.lock"

  if [[ ! -f "${lockfile}" ]] || [[ ! -s "${lockfile}" ]]; then
    echo "OK: Cargo.lock absent or empty (0 external dependencies)"
    return 0
  fi

  python3 - "${REPO_ROOT}" "${lockfile}" <<'PY'
import json
import re
import subprocess
import sys
import tomllib

repo_root, lockfile = sys.argv[1], sys.argv[2]

with open(lockfile, "rb") as fh:
    lock_data = tomllib.load(fh)

packages = lock_data.get("package", [])
external_pkgs = [p for p in packages if "source" in p]

if not external_pkgs:
    print(f"OK: Cargo.lock verified ({len(packages)} workspace packages, 0 external dependencies)")
    sys.exit(0)

# External dependencies exist: inspect resolved SPDX licenses via cargo metadata
proc = subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--locked"],
    cwd=repo_root,
    capture_output=True,
    text=True,
    check=False,
)
if proc.returncode != 0:
    print(f"VIOLATION: cargo metadata failed while auditing Cargo.lock: {proc.stderr.strip()}", file=sys.stderr)
    sys.exit(1)

meta = json.loads(proc.stdout)
workspace_ids = set(meta.get("workspace_members", []))
copyleft_re = re.compile(r"\b(?:A?L?GPL)\b", re.IGNORECASE)
permissive_re = re.compile(r"\b(?:MIT|Apache-2\.0|BSD|ISC|Zlib|BSL-1\.0|Unlicense|CC0-1\.0)\b", re.IGNORECASE)

violations = []
for pkg in meta.get("packages", []):
    if pkg.get("id") in workspace_ids:
        continue
    lic = pkg.get("license") or ""
    if copyleft_re.search(lic):
        # Allow dual-licensed crates only if a permissive OR alternative exists
        or_branches = [b.strip() for b in re.split(r"\bOR\b", lic)]
        has_permissive_branch = any(
            permissive_re.search(b) and not copyleft_re.search(b) for b in or_branches
        )
        if not has_permissive_branch:
            violations.append(
                f"VIOLATION: Copyleft crate dependency '{pkg['name']} {pkg['version']}' has license '{lic}'"
            )

if violations:
    for v in violations:
        print(v, file=sys.stderr)
    sys.exit(1)

print(f"OK: Cargo.lock license audit passed ({len(external_pkgs)} external dependencies, 0 GPL/LGPL)")
PY
}

check_tracked_git_files() {
  local -a tracked_files=()
  while IFS= read -r -d '' rel_path; do
    tracked_files+=("${REPO_ROOT}/${rel_path}")
  done < <(git -C "${REPO_ROOT}" ls-files -z)

  if [[ "${#tracked_files[@]}" -eq 0 ]]; then
    echo "OK: No tracked git files to scan for Apple binaries"
    return 0
  fi

  scan_paths_for_apple_artifacts "${tracked_files[@]}"
  echo "OK: Apple Mach-O/Img4/ECID/serial hygiene scan passed (${#tracked_files[@]} tracked files)"
}

main() {
  case "${1:-}" in
    --test-fixture-bad-magic)
      run_test_fixture_bad_magic
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    "")
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac

  local status=0
  check_upstreams_manifest || status=1
  check_crates_spdx || status=1
  check_patches_spdx || status=1
  check_cargo_lock_licenses || status=1
  check_tracked_git_files || status=1

  if [[ "${status}" -ne 0 ]]; then
    echo "FAIL: Repository hygiene audit detected one or more violations." >&2
    exit 1
  fi

  echo "PASS: All repository license, manifest, and Apple-binary hygiene checks succeeded."
}

main "$@"
