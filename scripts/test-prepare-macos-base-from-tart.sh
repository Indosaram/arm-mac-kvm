#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Self-contained verification suite for scripts/prepare-macos-base-from-tart.sh
# using synthetic Tart fixtures (zero proprietary Apple artifacts), including
# macOS 27.2 ASIF -> RAW conversion detection.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREP_SCRIPT="${SCRIPT_DIR}/prepare-macos-base-from-tart.sh"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/test-prepare-tart.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

SRC_DIR="${TMP_ROOT}/tart-src"
ASIF_SRC_DIR="${TMP_ROOT}/tart-asif-src"
OUT_DRY="${TMP_ROOT}/out-dry"
OUT_REAL="${TMP_ROOT}/out-real"
OUT_ASIF="${TMP_ROOT}/out-asif"
mkdir -p "$SRC_DIR" "$ASIF_SRC_DIR"

# Synthetic 64-bit ECID (0x0123456789abcdef) encoded as a binary plist like Tart config.json
python3 - "$SRC_DIR" "$ASIF_SRC_DIR" <<'PYEOF'
import base64
import json
import os
import plistlib
import sys

src, asif_src = sys.argv[1], sys.argv[2]
ecid_b64 = base64.b64encode(plistlib.dumps({"ECID": 0x0123456789ABCDEF}, fmt=plistlib.FMT_BINARY)).decode("ascii")

for target, fmt in ((src, "raw"), (asif_src, "asif")):
    with open(os.path.join(target, "config.json"), "w", encoding="utf-8") as fh:
        json.dump({"ecid": ecid_b64, "os": "darwin", "arch": "arm64", "diskFormat": fmt}, fh)
    with open(os.path.join(target, "nvram.bin"), "wb") as fh:
        fh.write(b"\xAA" * 16384)
        fh.write(b"AUX_PAYLOAD_" + (b"\x55" * (4096 - 12)))
    with open(os.path.join(target, "disk.img"), "wb") as fh:
        fh.write(b"SYNTHETIC_DISK_IMAGE_" + fmt.encode("ascii"))
PYEOF

echo "[1/4] Dry-run JSON validation..."
DRY_JSON="$("$PREP_SCRIPT" --source-dir "$SRC_DIR" --out-dir "$OUT_DRY" --name macos-27.2-test --dry-run --json)"
python3 - "$DRY_JSON" "$OUT_DRY" <<'PYEOF'
import json, os, sys
d = json.loads(sys.argv[1])
assert d["status"] == "dry-run", d
assert d["ecid"] == "0x0123456789abcdef", d
assert d["source_disk_format"] == "raw", d
assert d["disk_mode"] == "symlink", d
assert d["nvram_bytes"] == 20480, d
assert d["aux_bytes"] == 4096, d
assert not os.path.exists(sys.argv[2]), "dry-run must not create out_dir"
PYEOF

echo "[2/4] Materialize raw aux.img, symlink disk.img, and verify receipt..."
REAL_JSON="$("$PREP_SCRIPT" --source-dir "$SRC_DIR" --out-dir "$OUT_REAL" --name macos-27.2-test --json)"
python3 - "$REAL_JSON" "$OUT_REAL" <<'PYEOF'
import json, os, sys
d = json.loads(sys.argv[1])
out_dir = sys.argv[2]
assert d["status"] == "prepared", d
assert d["ecid"] == "0x0123456789abcdef", d
aux_path = os.path.join(out_dir, "aux.img")
disk_path = os.path.join(out_dir, "disk.img")
receipt_path = os.path.join(out_dir, "prepare-receipt.json")
assert os.path.isfile(aux_path)
with open(aux_path, "rb") as fh:
    data = fh.read()
assert len(data) == 4096, len(data)
assert data.startswith(b"AUX_PAYLOAD_"), data[:16]
assert os.path.islink(disk_path)
with open(receipt_path, "r", encoding="utf-8") as fh:
    receipt = json.load(fh)
assert receipt["ecid"] == "0x0123456789abcdef"
assert receipt["header_stripped_bytes"] == 16384
PYEOF

echo "[3/4] ASIF -> RAW conversion path (macOS 27.2 Tart OCI format)..."
FAKE_DISKUTIL="${TMP_ROOT}/fake-diskutil"
cat > "$FAKE_DISKUTIL" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Expected: image create from --format RAW <src> <dst>
if [[ "$1" != "image" || "$2" != "create" || "$3" != "from" || "$4" != "--format" || "$5" != "RAW" ]]; then
  echo "unexpected diskutil args: $*" >&2
  exit 1
fi
printf 'CONVERTED_RAW_FROM_%s' "$(cat "$6")" > "$7"
EOF
chmod +x "$FAKE_DISKUTIL"

ASIF_JSON="$(DISKUTIL_BIN="$FAKE_DISKUTIL" "$PREP_SCRIPT" --source-dir "$ASIF_SRC_DIR" --out-dir "$OUT_ASIF" --name macos-27.2-asif --json)"
python3 - "$ASIF_JSON" "$OUT_ASIF" <<'PYEOF'
import json, os, sys
d = json.loads(sys.argv[1])
out_dir = sys.argv[2]
assert d["status"] == "prepared", d
assert d["source_disk_format"] == "asif", d
assert d["disk_mode"] == "asif-to-raw", d
disk_path = os.path.join(out_dir, "disk.img")
assert os.path.isfile(disk_path) and not os.path.islink(disk_path)
with open(disk_path, "rb") as fh:
    assert fh.read() == b"CONVERTED_RAW_FROM_SYNTHETIC_DISK_IMAGE_asif"
PYEOF

echo "[4/4] Negative test: reject undersized nvram.bin..."
BAD_SRC="${TMP_ROOT}/bad-src"
mkdir -p "$BAD_SRC"
cp "${SRC_DIR}/config.json" "${SRC_DIR}/disk.img" "$BAD_SRC/"
printf 'tiny' > "${BAD_SRC}/nvram.bin"
if "$PREP_SCRIPT" --source-dir "$BAD_SRC" --out-dir "${TMP_ROOT}/out-bad" >/dev/null 2>&1; then
  echo "error: expected failure for undersized nvram.bin" >&2
  exit 1
fi

echo "PASS: test-prepare-macos-base-from-tart.sh (4/4)"
