#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# macOS-side helper to pre-translate an Apple Virtualization.framework macOS
# disk image for non-Apple ARM64 Linux KVM hosts using native macOS APFS
# (`hdiutil`), `arm-mac-xlate`, and APFS SSV snapshot/re-bless (`bless`).
#
# This script NEVER uses Linux RW APFS drivers and must run on macOS (`Darwin`)
# unless `--dry-run` is specified.

set -euo pipefail

DISK_PATH=""
OUTPUT_PATH=""
XLATE_BIN="arm-mac-xlate"
PROFILE="macos-27.2.1"
DRY_RUN=0

ATTACHED_DEVICE=""

usage() {
  cat <<'EOF'
Usage: scripts/mac-pretranslate-image.sh --disk <disk.img> --output <out.img> [options]

Pre-translate a macOS ARM64 disk image on macOS using native APFS tools
(hdiutil + arm-mac-xlate + bless) before importing onto a non-Apple ARM64 Linux
KVM host with `arm-mac-kvm import --xlate-status pre-translated`.

Required:
  --disk <path>       Source macOS Virtualization.framework disk image
  --output <path>     Destination path for pre-translated disk image copy

Options:
  --xlate-bin <path>  Path to arm-mac-xlate binary (default: arm-mac-xlate)
  --profile <name>    arm-mac-xlate profile (default: macos-27.2.1)
  --dry-run           Print planned macOS APFS/xlate/bless steps without executing
  -h, --help          Show this help message
EOF
}

cleanup() {
  if [[ -n "${ATTACHED_DEVICE}" ]]; then
    echo "[mac-pretranslate] Detaching ${ATTACHED_DEVICE}..." >&2
    hdiutil detach "${ATTACHED_DEVICE}" >/dev/null 2>&1 || hdiutil detach -force "${ATTACHED_DEVICE}" >/dev/null 2>&1 || true
    ATTACHED_DEVICE=""
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --disk)
        [[ $# -ge 2 ]] || { echo "error: --disk requires a path" >&2; exit 2; }
        DISK_PATH="$2"
        shift 2
        ;;
      --output)
        [[ $# -ge 2 ]] || { echo "error: --output requires a path" >&2; exit 2; }
        OUTPUT_PATH="$2"
        shift 2
        ;;
      --xlate-bin)
        [[ $# -ge 2 ]] || { echo "error: --xlate-bin requires a path" >&2; exit 2; }
        XLATE_BIN="$2"
        shift 2
        ;;
      --profile)
        [[ $# -ge 2 ]] || { echo "error: --profile requires a value" >&2; exit 2; }
        PROFILE="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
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

  if [[ -z "${DISK_PATH}" ]] || [[ -z "${OUTPUT_PATH}" ]]; then
    echo "error: --disk and --output are required" >&2
    usage >&2
    exit 2
  fi
}

print_dry_run_plan() {
  local host_os
  host_os="$(uname -s)"
  cat <<EOF
[mac-pretranslate] DRY-RUN MODE (host=${host_os}; no disk mutations performed)
  source_disk : ${DISK_PATH}
  output_disk : ${OUTPUT_PATH}
  xlate_bin   : ${XLATE_BIN}
  profile     : ${PROFILE}

Planned native macOS APFS + arm-mac-xlate + SSV re-bless steps:
  1. Verify macOS host (uname -s == Darwin; never invoke Linux RW APFS drivers).
  2. Copy source disk image (APFS clonefile when available):
     cp -c "${DISK_PATH}" "${OUTPUT_PATH}" || cp "${DISK_PATH}" "${OUTPUT_PATH}"
  3. Attach APFS container read-write via native macOS hdiutil:
     hdiutil attach -imagekey diskimage-class=CRawDiskImage -owners on -nobrowse "${OUTPUT_PATH}"
  4. Translate dyld_shared_cache and arm64e Mach-O payloads on the mounted System volume:
     "${XLATE_BIN}" --input "<MOUNT>/System/Library/dyld/dyld_shared_cache_arm64e" \\
       --output "<MOUNT>/System/Library/dyld/dyld_shared_cache_arm64e" \\
       --profile "${PROFILE}" --report "<OUTPUT_DIR>/xlate-report.json"
  5. Create updated APFS snapshot and re-bless bootable volume (SSV unsealed for xlate):
     bless --mount "<MOUNT>" --create-snapshot --bootefi
  6. Detach disk image cleanly:
     hdiutil detach "<DISK_DEVICE>"
  7. Transfer "${OUTPUT_PATH}" + aux.img to your ARM64 Linux KVM host and import:
     arm-mac-kvm import --disk "${OUTPUT_PATH}" --aux <aux.img> --ecid <hex> \\
       --name <base-image> --xlate-status pre-translated
EOF
}

run_macos_pretranslate() {
  local host_os
  host_os="$(uname -s)"
  if [[ "${host_os}" != "Darwin" ]]; then
    echo "error: mac-pretranslate-image.sh requires macOS (Darwin), found '${host_os}'." >&2
    echo "hint: Linux RW APFS writes on sealed SSV volumes are intentionally unsupported." >&2
    echo "      Run this script on macOS, or use 'arm-mac-kvm restore --ipsw' on Linux." >&2
    exit 1
  fi

  if [[ ! -f "${DISK_PATH}" ]]; then
    echo "error: source disk image not found: ${DISK_PATH}" >&2
    exit 1
  fi

  if ! command -v "${XLATE_BIN}" >/dev/null 2>&1 && [[ ! -x "${XLATE_BIN}" ]]; then
    echo "error: arm-mac-xlate binary not found or not executable: ${XLATE_BIN}" >&2
    exit 1
  fi

  for tool in hdiutil bless; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
      echo "error: required macOS utility '${tool}' not found in PATH" >&2
      exit 1
    fi
  done

  trap cleanup EXIT

  mkdir -p "$(dirname "${OUTPUT_PATH}")"
  echo "[mac-pretranslate] Copying ${DISK_PATH} -> ${OUTPUT_PATH}..."
  cp -c "${DISK_PATH}" "${OUTPUT_PATH}" 2>/dev/null || cp "${DISK_PATH}" "${OUTPUT_PATH}"

  echo "[mac-pretranslate] Attaching APFS image via native macOS hdiutil..."
  local attach_output
  attach_output="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -owners on -nobrowse "${OUTPUT_PATH}")"

  ATTACHED_DEVICE="$(awk 'NR==1 {print $1}' <<< "${attach_output}")"
  local mount_point
  mount_point="$(awk '/\/Volumes\// { idx = index($0, "/Volumes/"); print substr($0, idx); exit }' <<< "${attach_output}")"

  if [[ -z "${ATTACHED_DEVICE}" ]] || [[ -z "${mount_point}" ]]; then
    echo "error: failed to locate attached APFS device or mount point from hdiutil output" >&2
    echo "${attach_output}" >&2
    exit 1
  fi

  echo "[mac-pretranslate] Mounted APFS volume at ${mount_point} (${ATTACHED_DEVICE})"

  local dyld_dir="${mount_point}/System/Library/dyld"
  local report_path="${OUTPUT_PATH}.xlate-report.json"

  if [[ -f "${dyld_dir}/dyld_shared_cache_arm64e" ]]; then
    echo "[mac-pretranslate] Translating dyld_shared_cache_arm64e with ${XLATE_BIN}..."
    "${XLATE_BIN}" \
      --input "${dyld_dir}/dyld_shared_cache_arm64e" \
      --output "${dyld_dir}/dyld_shared_cache_arm64e" \
      --profile "${PROFILE}" \
      --report "${report_path}"
  else
    echo "error: expected dyld_shared_cache_arm64e not found under ${dyld_dir}" >&2
    exit 1
  fi

  echo "[mac-pretranslate] Creating APFS snapshot and re-blessing boot volume..."
  bless --mount "${mount_point}" --create-snapshot --bootefi

  cleanup
  echo "[mac-pretranslate] Completed pre-translation -> ${OUTPUT_PATH}"
  echo "[mac-pretranslate] Import on Linux with: arm-mac-kvm import --disk \"${OUTPUT_PATH}\" --aux <aux.img> --ecid <hex> --name <base-image> --xlate-status pre-translated"
}

main() {
  parse_args "$@"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    print_dry_run_plan
    exit 0
  fi
  run_macos_pretranslate
}

main "$@"
