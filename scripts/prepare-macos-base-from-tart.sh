#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Prepare a Tart Virtualization.framework macOS VM directory (for example
# macOS 27.2 Golden Gate from ghcr.io/cirruslabs/macos-golden-gate-base:latest)
# for import into `arm-mac-kvm import`.
#
# What this script does:
#   1. Parses the 64-bit hex ECID and `diskFormat` (`raw` or `asif`) from Tart's
#      `config.json` (ECID stored as base64 binary plist or hex).
#   2. Strips the 0x4000-byte Virtualization.framework NVRAM header from
#      `nvram.bin` into a raw `aux.img` compatible with Ambrosia/QEMU `vmapple`.
#   3. Stages `disk.img`:
#      - If `diskFormat == "asif"` (macOS 27.2+ Tart OCI images), converts ASIF -> RAW
#        via `diskutil image create from --format RAW` because Linux QEMU/KVM cannot
#        read Apple's ASIF container directly.
#      - Otherwise symlinks `disk.img` (or copies with `--copy-disk`).
#   4. Writes `prepare-receipt.json` and prints the exact `arm-mac-kvm import` command.

set -euo pipefail

SOURCE_DIR=""
OUT_DIR=""
IMAGE_NAME="macos-27.2-base"
COPY_DISK=0
DRY_RUN=0
JSON_OUT=0
DISKUTIL_BIN="${DISKUTIL_BIN:-diskutil}"

usage() {
  cat <<'EOF'
Usage: scripts/prepare-macos-base-from-tart.sh --source-dir <tart-vm-dir> --out-dir <dir> [options]

Required:
  --source-dir <dir>    Directory containing Tart config.json, disk.img, and nvram.bin
  --out-dir <dir>       Output directory for aux.img, disk.img, and prepare-receipt.json

Options:
  --name <image-name>   Target base image name for `arm-mac-kvm import` (default: macos-27.2-base)
  --copy-disk           Copy raw disk.img instead of symlinking it (ignored for ASIF, which always converts)
  --dry-run             Parse config and validate inputs without writing files
  --json                Emit machine-readable JSON output
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-dir)
      SOURCE_DIR="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --name)
      IMAGE_NAME="${2:-}"
      shift 2
      ;;
    --copy-disk)
      COPY_DISK=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --json)
      JSON_OUT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$SOURCE_DIR" || -z "$OUT_DIR" ]]; then
  echo "error: --source-dir and --out-dir are required" >&2
  usage >&2
  exit 2
fi

if [[ ! "$IMAGE_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "error: invalid --name '$IMAGE_NAME' (allowed: [A-Za-z0-9._-]+)" >&2
  exit 2
fi

CONFIG_JSON="${SOURCE_DIR%/}/config.json"
DISK_IMG="${SOURCE_DIR%/}/disk.img"
NVRAM_BIN="${SOURCE_DIR%/}/nvram.bin"

for req in "$CONFIG_JSON" "$DISK_IMG" "$NVRAM_BIN"; do
  if [[ ! -f "$req" ]]; then
    echo "error: required Tart artifact missing: $req" >&2
    exit 1
  fi
done

NVRAM_SIZE="$(wc -c < "$NVRAM_BIN" | tr -d '[:space:]')"
if (( NVRAM_SIZE <= 16384 )); then
  echo "error: nvram.bin is too small (${NVRAM_SIZE} bytes; expected > 16384 bytes)" >&2
  exit 1
fi

PARSED_META="$(python3 - "$CONFIG_JSON" <<'PYEOF'
import base64
import json
import plistlib
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

raw = cfg.get("ecid")
if not isinstance(raw, str) or not raw:
    raise SystemExit("error: config.json missing string 'ecid' field")

if raw.startswith("0x") or raw.startswith("0X"):
    ecid_val = int(raw, 16)
else:
    plist_bytes = base64.b64decode(raw)
    pl = plistlib.loads(plist_bytes)
    if not isinstance(pl, dict) or "ECID" not in pl:
        raise SystemExit("error: decoded ecid plist missing 'ECID' key")
    ecid_val = int(pl["ECID"])

if ecid_val <= 0 or ecid_val >= (1 << 64):
    raise SystemExit(f"error: ECID out of 64-bit unsigned range: {ecid_val}")

disk_format = str(cfg.get("diskFormat", "raw")).lower()
print(f"0x{ecid_val:016x} {disk_format}")
PYEOF
)"

read -r ECID_HEX SOURCE_DISK_FORMAT <<< "$PARSED_META"

AUX_OUT="${OUT_DIR%/}/aux.img"
DISK_OUT="${OUT_DIR%/}/disk.img"
RECEIPT_OUT="${OUT_DIR%/}/prepare-receipt.json"
AUX_EXPECTED_SIZE="$(( NVRAM_SIZE - 16384 ))"

if [[ "$SOURCE_DISK_FORMAT" == "asif" ]]; then
  DISK_MODE="asif-to-raw"
elif (( COPY_DISK == 1 )); then
  DISK_MODE="copy"
else
  DISK_MODE="symlink"
fi

IMPORT_CMD="arm-mac-kvm import --disk ${DISK_OUT} --aux ${AUX_OUT} --ecid ${ECID_HEX} --name ${IMAGE_NAME}"

if (( DRY_RUN == 0 )); then
  mkdir -p "$OUT_DIR"
  dd if="$NVRAM_BIN" of="$AUX_OUT" bs=16384 skip=1 status=none
  AUX_ACTUAL_SIZE="$(wc -c < "$AUX_OUT" | tr -d '[:space:]')"
  if (( AUX_ACTUAL_SIZE != AUX_EXPECTED_SIZE )); then
    echo "error: aux.img size mismatch (expected ${AUX_EXPECTED_SIZE}, got ${AUX_ACTUAL_SIZE})" >&2
    exit 1
  fi

  if [[ "$DISK_MODE" == "asif-to-raw" ]]; then
    if ! command -v "$DISKUTIL_BIN" >/dev/null 2>&1; then
      echo "error: ASIF disk conversion requires macOS 'diskutil' (not found: ${DISKUTIL_BIN})" >&2
      exit 1
    fi
    rm -f "$DISK_OUT"
    "$DISKUTIL_BIN" image create from --format RAW "$DISK_IMG" "$DISK_OUT"
  elif [[ "$DISK_MODE" == "copy" ]]; then
    cp "$DISK_IMG" "$DISK_OUT"
  else
    ABS_DISK="$(cd "$(dirname "$DISK_IMG")" && pwd)/$(basename "$DISK_IMG")"
    ln -sfn "$ABS_DISK" "$DISK_OUT"
  fi

  python3 - "$RECEIPT_OUT" "$SOURCE_DIR" "$OUT_DIR" "$IMAGE_NAME" "$ECID_HEX" "$SOURCE_DISK_FORMAT" "$NVRAM_SIZE" "$AUX_ACTUAL_SIZE" "$DISK_MODE" "$IMPORT_CMD" <<'PYEOF'
import json
import sys

receipt = {
    "schema_version": 1,
    "source_dir": sys.argv[2],
    "out_dir": sys.argv[3],
    "image_name": sys.argv[4],
    "ecid": sys.argv[5],
    "source_disk_format": sys.argv[6],
    "nvram_bytes": int(sys.argv[7]),
    "aux_bytes": int(sys.argv[8]),
    "header_stripped_bytes": 16384,
    "disk_mode": sys.argv[9],
    "import_command": sys.argv[10],
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(receipt, fh, indent=2)
    fh.write("\n")
PYEOF
fi

if (( JSON_OUT == 1 )); then
  python3 - "$SOURCE_DIR" "$OUT_DIR" "$IMAGE_NAME" "$ECID_HEX" "$SOURCE_DISK_FORMAT" "$NVRAM_SIZE" "$AUX_EXPECTED_SIZE" "$DISK_MODE" "$DRY_RUN" "$IMPORT_CMD" <<'PYEOF'
import json
import sys

payload = {
    "status": "dry-run" if int(sys.argv[9]) == 1 else "prepared",
    "source_dir": sys.argv[1],
    "out_dir": sys.argv[2],
    "image_name": sys.argv[3],
    "ecid": sys.argv[4],
    "source_disk_format": sys.argv[5],
    "nvram_bytes": int(sys.argv[6]),
    "aux_bytes": int(sys.argv[7]),
    "disk_mode": sys.argv[8],
    "import_command": sys.argv[10],
}
print(json.dumps(payload, indent=2))
PYEOF
else
  if (( DRY_RUN == 1 )); then
    echo "[dry-run] Validated Tart source: $SOURCE_DIR"
  else
    echo "Prepared Tart macOS base image artifacts in: $OUT_DIR"
  fi
  echo "  image_name         : $IMAGE_NAME"
  echo "  ecid               : $ECID_HEX"
  echo "  source_disk_format : $SOURCE_DISK_FORMAT"
  echo "  aux.img            : $AUX_OUT (${AUX_EXPECTED_SIZE} bytes, stripped 16384-byte VF header)"
  echo "  disk.img           : $DISK_OUT (${DISK_MODE})"
  echo "  import cmd         : $IMPORT_CMD"
fi
