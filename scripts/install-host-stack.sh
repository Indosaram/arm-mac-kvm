#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# One-stop atomic installer for the ARM64 Linux arm-mac-kvm host stack:
#   - qemu/bin/qemu-system-aarch64
#   - ambrosia/ambrosia.bin
#   - bin/arm-mac-kvm
#   - bin/host-doctor
#   - bin/arm-mac-xlate
#
# Supports staged directories, .tar.gz archives, and GitHub Actions artifacts,
# enforces fail-closed SHA-256 verification when SHA256SUMS is present or
# supplied, installs atomically, and emits SHA256SUMS + INSTALL_RECEIPT.json.

set -euo pipefail

DEFAULT_PREFIX="${HOME}/host-stack"
DEFAULT_REPO="Indosaram/arm-mac-kvm"
DEFAULT_ARTIFACT="arm-mac-kvm-host-stack-arm64"

SOURCE_TYPE=""
FROM_DIR=""
FROM_TARBALL=""
FROM_GH_RUN=""
REPO="${DEFAULT_REPO}"
PREFIX="${DEFAULT_PREFIX}"
CHECKSUMS_FILE=""
SKIP_DOCTOR=0
DRY_RUN=0
JSON_OUTPUT=0

REQUIRED_EXECUTABLES=(
  "qemu/bin/qemu-system-aarch64"
  "bin/arm-mac-kvm"
  "bin/host-doctor"
  "bin/arm-mac-xlate"
)

REQUIRED_ARTIFACTS=(
  "qemu/bin/qemu-system-aarch64"
  "ambrosia/ambrosia.bin"
  "bin/arm-mac-kvm"
  "bin/host-doctor"
  "bin/arm-mac-xlate"
)

STAGING_DIR=""
TEMP_WORK_DIR=""
BACKUP_DIR=""

cleanup() {
  local rc=$?
  if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" && ! -e "${PREFIX}" ]]; then
    mv "${BACKUP_DIR}" "${PREFIX}" 2>/dev/null || true
  fi
  if [[ -n "${STAGING_DIR}" && -d "${STAGING_DIR}" ]]; then
    rm -rf "${STAGING_DIR}"
  fi
  if [[ -n "${TEMP_WORK_DIR}" && -d "${TEMP_WORK_DIR}" ]]; then
    rm -rf "${TEMP_WORK_DIR}"
  fi
  if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" && -e "${PREFIX}" ]]; then
    rm -rf "${BACKUP_DIR}"
  fi
  exit "${rc}"
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/install-host-stack.sh [SOURCE] [OPTIONS]

One-stop atomic installer for the ARM64 Linux arm-mac-kvm host stack.

Source (exactly one required):
  --from-dir <dir>             Install from a staged artifact directory.
  --from-tarball <path.tar.gz> Extract and install from a host-stack tarball.
  --from-gh-run <run_id>       Download arm-mac-kvm-host-stack-arm64 via gh CLI
                               and install it.

Options:
  --repo <owner/repo>          GitHub repository for --from-gh-run
                               (default: Indosaram/arm-mac-kvm).
  --prefix <dir>               Destination prefix (default: $HOME/host-stack).
  --checksums <SHA256SUMS>     Explicit SHA256SUMS file to verify before
                               installing (auto-detected if SHA256SUMS exists
                               inside the source directory or tarball).
  --skip-doctor                Skip running <prefix>/bin/host-doctor --json on
                               aarch64 Linux hosts after install.
  --dry-run                    Print the install plan without mutating disk.
  --json                       Emit structured JSON output.
  --help, -h                   Show this help message and exit.
EOF
}

die_usage() {
  local msg="$1"
  printf 'ERROR: %s\n\n' "${msg}" >&2
  usage >&2
  exit 2
}

die() {
  local msg="$1"
  printf 'ERROR: %s\n' "${msg}" >&2
  exit 1
}

set_source() {
  local kind="$1"
  if [[ -n "${SOURCE_TYPE}" ]]; then
    die_usage "Specify only one source: --from-dir, --from-tarball, or --from-gh-run"
  fi
  SOURCE_TYPE="${kind}"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --from-dir)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--from-dir requires a directory path"
        fi
        set_source "dir"
        FROM_DIR="$2"
        shift 2
        ;;
      --from-dir=*)
        set_source "dir"
        FROM_DIR="${1#*=}"
        if [[ -z "${FROM_DIR}" ]]; then
          die_usage "--from-dir requires a directory path"
        fi
        shift
        ;;
      --from-tarball)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--from-tarball requires a tarball path"
        fi
        set_source "tarball"
        FROM_TARBALL="$2"
        shift 2
        ;;
      --from-tarball=*)
        set_source "tarball"
        FROM_TARBALL="${1#*=}"
        if [[ -z "${FROM_TARBALL}" ]]; then
          die_usage "--from-tarball requires a tarball path"
        fi
        shift
        ;;
      --from-gh-run)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--from-gh-run requires a GitHub Actions run ID"
        fi
        set_source "gh-run"
        FROM_GH_RUN="$2"
        shift 2
        ;;
      --from-gh-run=*)
        set_source "gh-run"
        FROM_GH_RUN="${1#*=}"
        if [[ -z "${FROM_GH_RUN}" ]]; then
          die_usage "--from-gh-run requires a GitHub Actions run ID"
        fi
        shift
        ;;
      --repo)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--repo requires an owner/repo value"
        fi
        REPO="$2"
        shift 2
        ;;
      --repo=*)
        REPO="${1#*=}"
        if [[ -z "${REPO}" ]]; then
          die_usage "--repo requires an owner/repo value"
        fi
        shift
        ;;
      --prefix)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--prefix requires a directory path"
        fi
        PREFIX="$2"
        shift 2
        ;;
      --prefix=*)
        PREFIX="${1#*=}"
        if [[ -z "${PREFIX}" ]]; then
          die_usage "--prefix requires a directory path"
        fi
        shift
        ;;
      --checksums)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--checksums requires a file path"
        fi
        CHECKSUMS_FILE="$2"
        shift 2
        ;;
      --checksums=*)
        CHECKSUMS_FILE="${1#*=}"
        if [[ -z "${CHECKSUMS_FILE}" ]]; then
          die_usage "--checksums requires a file path"
        fi
        shift
        ;;
      --skip-doctor)
        SKIP_DOCTOR=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --json)
        JSON_OUTPUT=1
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

  if [[ -z "${SOURCE_TYPE}" ]]; then
    die_usage "One of --from-dir, --from-tarball, or --from-gh-run is required"
  fi
}

abs_path() {
  python3 - "$1" <<'PY'
import os
import sys

print(os.path.abspath(os.path.expanduser(sys.argv[1])))
PY
}

detect_sha256_tool() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf 'sha256sum\n'
  elif command -v shasum >/dev/null 2>&1; then
    printf 'shasum\n'
  else
    die "Neither sha256sum nor shasum is available on PATH"
  fi
}

verify_checksums_in_dir() {
  local target_dir="$1"
  local sums_file="$2"
  local sha_tool
  sha_tool="$(detect_sha256_tool)"

  if [[ ! -f "${sums_file}" ]]; then
    die "Checksums file not found: ${sums_file}"
  fi
  if [[ ! -s "${sums_file}" ]]; then
    die "Checksums file is empty: ${sums_file}"
  fi

  local sums_abs
  sums_abs="$(abs_path "${sums_file}")"

  if [[ "${sha_tool}" == "sha256sum" ]]; then
    (cd "${target_dir}" && sha256sum -c "${sums_abs}" >/dev/null) || \
      die "SHA-256 checksum verification failed against ${sums_file}"
  else
    (cd "${target_dir}" && shasum -a 256 -c "${sums_abs}" >/dev/null) || \
      die "SHA-256 checksum verification failed against ${sums_file}"
  fi
}

generate_sha256sums() {
  local target_dir="$1"
  local out_file="$2"
  local sha_tool
  sha_tool="$(detect_sha256_tool)"

  if [[ "${sha_tool}" == "sha256sum" ]]; then
    (cd "${target_dir}" && sha256sum "${REQUIRED_ARTIFACTS[@]}" > "${out_file}")
  else
    (cd "${target_dir}" && shasum -a 256 "${REQUIRED_ARTIFACTS[@]}" > "${out_file}")
  fi
}

locate_payload_root() {
  local candidate="$1"
  if [[ -f "${candidate}/qemu/bin/qemu-system-aarch64" ]]; then
    printf '%s\n' "${candidate}"
    return 0
  fi

  # Handle tarballs/artifacts that wrap files in a single top-level directory.
  local -a subdirs=()
  local entry
  for entry in "${candidate}"/*; do
    if [[ -d "${entry}" ]]; then
      subdirs+=("${entry}")
    fi
  done

  if [[ "${#subdirs[@]}" -eq 1 && -f "${subdirs[0]}/qemu/bin/qemu-system-aarch64" ]]; then
    printf '%s\n' "${subdirs[0]}"
    return 0
  fi

  die "Could not locate host-stack payload (missing qemu/bin/qemu-system-aarch64) in ${candidate}"
}

emit_dry_run_plan() {
  local prefix_abs source_value host_os host_arch will_run_doctor
  prefix_abs="$(abs_path "${PREFIX}")"
  host_os="$(uname -s)"
  host_arch="$(uname -m)"

  case "${SOURCE_TYPE}" in
    dir)
      source_value="$(abs_path "${FROM_DIR}")"
      ;;
    tarball)
      source_value="$(abs_path "${FROM_TARBALL}")"
      ;;
    gh-run)
      source_value="${REPO}@${FROM_GH_RUN}:${DEFAULT_ARTIFACT}"
      ;;
  esac

  if [[ "${SKIP_DOCTOR}" -eq 0 && "${host_os}" == "Linux" && "${host_arch}" == "aarch64" ]]; then
    will_run_doctor="true"
  else
    will_run_doctor="false"
  fi

  if [[ "${JSON_OUTPUT}" -eq 1 ]]; then
    python3 - \
      "${SOURCE_TYPE}" \
      "${source_value}" \
      "${prefix_abs}" \
      "${CHECKSUMS_FILE}" \
      "${SKIP_DOCTOR}" \
      "${will_run_doctor}" \
      "${host_os}" \
      "${host_arch}" \
      "${REQUIRED_ARTIFACTS[@]}" <<'PY'
import json
import sys

(
    source_type,
    source_value,
    prefix_abs,
    checksums_file,
    skip_doctor,
    will_run_doctor,
    host_os,
    host_arch,
) = sys.argv[1:9]
artifacts = sys.argv[9:]

plan = {
    "mode": "dry-run",
    "source_type": source_type,
    "source": source_value,
    "prefix": prefix_abs,
    "staging_pattern": f"{prefix_abs}.staging.<pid>",
    "checksums_explicit": checksums_file or None,
    "auto_verify_source_checksums": True,
    "skip_doctor": skip_doctor == "1",
    "will_run_doctor": will_run_doctor == "true",
    "host_os": host_os,
    "host_arch": host_arch,
    "required_artifacts": artifacts,
    "generated_files": [
        f"{prefix_abs}/SHA256SUMS",
        f"{prefix_abs}/INSTALL_RECEIPT.json",
    ],
}
print(json.dumps(plan, indent=2))
PY
  else
    cat <<EOF
Dry-run install plan (no files will be modified):
  Source type:  ${SOURCE_TYPE}
  Source:       ${source_value}
  Prefix:       ${prefix_abs}
  Staging:      ${prefix_abs}.staging.<pid>
  Checksums:    ${CHECKSUMS_FILE:-auto-detect SHA256SUMS in source}
  Run doctor:   ${will_run_doctor} (host: ${host_os}/${host_arch}, --skip-doctor=${SKIP_DOCTOR})
  Artifacts:    ${REQUIRED_ARTIFACTS[*]}
EOF
  fi
}

prepare_source_dir() {
  local work_dir="$1"
  case "${SOURCE_TYPE}" in
    dir)
      local src_abs
      src_abs="$(abs_path "${FROM_DIR}")"
      if [[ ! -d "${src_abs}" ]]; then
        die "Source directory does not exist: ${src_abs}"
      fi
      locate_payload_root "${src_abs}"
      ;;
    tarball)
      local tb_abs
      tb_abs="$(abs_path "${FROM_TARBALL}")"
      if [[ ! -f "${tb_abs}" ]]; then
        die "Source tarball does not exist: ${tb_abs}"
      fi
      local extract_dir="${work_dir}/extracted"
      mkdir -p "${extract_dir}"
      tar -xzf "${tb_abs}" -C "${extract_dir}"
      locate_payload_root "${extract_dir}"
      ;;
    gh-run)
      if ! command -v gh >/dev/null 2>&1; then
        die "gh CLI is required for --from-gh-run but was not found on PATH"
      fi
      local dl_dir="${work_dir}/gh-download"
      mkdir -p "${dl_dir}"
      gh run download "${FROM_GH_RUN}" \
        --repo "${REPO}" \
        --name "${DEFAULT_ARTIFACT}" \
        --dir "${dl_dir}"

      # If the downloaded artifact contains a tarball, extract it automatically.
      if [[ ! -f "${dl_dir}/qemu/bin/qemu-system-aarch64" ]]; then
        local -a tarballs=()
        local candidate
        for candidate in "${dl_dir}"/*.tar.gz "${dl_dir}"/*.tgz; do
          if [[ -f "${candidate}" ]]; then
            tarballs+=("${candidate}")
          fi
        done
        if [[ "${#tarballs[@]}" -eq 1 ]]; then
          local extract_dir="${work_dir}/gh-extracted"
          mkdir -p "${extract_dir}"
          tar -xzf "${tarballs[0]}" -C "${extract_dir}"
          locate_payload_root "${extract_dir}"
          return 0
        fi
      fi
      locate_payload_root "${dl_dir}"
      ;;
    *)
      die "Unsupported source type: ${SOURCE_TYPE}"
      ;;
  esac
}

verify_staged_artifacts() {
  local stage_dir="$1"
  local rel_path

  for rel_path in "${REQUIRED_ARTIFACTS[@]}"; do
    if [[ ! -f "${stage_dir}/${rel_path}" ]]; then
      die "Missing required host-stack artifact: ${rel_path}"
    fi
    if [[ ! -s "${stage_dir}/${rel_path}" ]]; then
      die "Host-stack artifact is empty: ${rel_path}"
    fi
  done

  for rel_path in "${REQUIRED_EXECUTABLES[@]}"; do
    if [[ ! -x "${stage_dir}/${rel_path}" ]]; then
      die "Host-stack binary is not executable: ${rel_path}"
    fi
  done
}

write_install_receipt() {
  local stage_dir="$1"
  local prefix_abs="$2"
  local source_value="$3"
  local checksum_verified="$4"
  local checksum_source="$5"
  local doctor_ran="$6"
  local doctor_status="$7"
  local receipt_path="${stage_dir}/INSTALL_RECEIPT.json"

  python3 - \
    "${stage_dir}" \
    "${prefix_abs}" \
    "${SOURCE_TYPE}" \
    "${source_value}" \
    "${checksum_verified}" \
    "${checksum_source}" \
    "${doctor_ran}" \
    "${doctor_status}" \
    "$(uname -s)" \
    "$(uname -m)" \
    "${receipt_path}" \
    "${REQUIRED_ARTIFACTS[@]}" <<'PY'
import datetime
import hashlib
import json
import os
import sys

(
    stage_dir,
    prefix_abs,
    source_type,
    source_value,
    checksum_verified,
    checksum_source,
    doctor_ran,
    doctor_status,
    host_os,
    host_arch,
    receipt_path,
) = sys.argv[1:12]
rel_artifacts = sys.argv[12:]

artifacts_info = []
for rel in rel_artifacts:
    fpath = os.path.join(stage_dir, rel)
    h = hashlib.sha256()
    with open(fpath, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    st = os.stat(fpath)
    artifacts_info.append(
        {
            "path": rel,
            "sha256": h.hexdigest(),
            "size_bytes": st.st_size,
            "executable": os.access(fpath, os.X_OK),
        }
    )

receipt = {
    "schema_version": 1,
    "installed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    ),
    "source_type": source_type,
    "source": source_value,
    "prefix": prefix_abs,
    "checksum_verified": checksum_verified == "true",
    "checksum_source": checksum_source or None,
    "host_os": host_os,
    "host_arch": host_arch,
    "host_doctor": {
        "ran": doctor_ran == "true",
        "status": doctor_status,
    },
    "artifacts": artifacts_info,
}

with open(receipt_path, "w", encoding="utf-8") as fh:
    json.dump(receipt, fh, indent=2)
    fh.write("\n")
PY
}

main() {
  parse_args "$@"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    emit_dry_run_plan
    exit 0
  fi

  local prefix_abs prefix_parent source_value
  prefix_abs="$(abs_path "${PREFIX}")"
  PREFIX="${prefix_abs}"
  prefix_parent="$(dirname "${prefix_abs}")"

  case "${SOURCE_TYPE}" in
    dir)
      source_value="$(abs_path "${FROM_DIR}")"
      ;;
    tarball)
      source_value="$(abs_path "${FROM_TARBALL}")"
      ;;
    gh-run)
      source_value="${REPO}@${FROM_GH_RUN}:${DEFAULT_ARTIFACT}"
      ;;
  esac

  mkdir -p "${prefix_parent}"

  STAGING_DIR="${prefix_abs}.staging.$$"
  TEMP_WORK_DIR="${STAGING_DIR}/.extract"
  mkdir -p "${STAGING_DIR}" "${TEMP_WORK_DIR}"

  local payload_root
  payload_root="$(prepare_source_dir "${TEMP_WORK_DIR}")"

  # Fail-closed checksum verification before staging files into place.
  local checksum_verified="false"
  local checksum_source=""
  if [[ -n "${CHECKSUMS_FILE}" ]]; then
    checksum_source="$(abs_path "${CHECKSUMS_FILE}")"
    verify_checksums_in_dir "${payload_root}" "${checksum_source}"
    checksum_verified="true"
  elif [[ -f "${payload_root}/SHA256SUMS" ]]; then
    checksum_source="${payload_root}/SHA256SUMS"
    verify_checksums_in_dir "${payload_root}" "${checksum_source}"
    checksum_verified="true"
  fi

  # Copy required host-stack files into staging directory preserving permissions.
  local rel_path dest_path
  for rel_path in "${REQUIRED_ARTIFACTS[@]}"; do
    if [[ ! -f "${payload_root}/${rel_path}" ]]; then
      die "Source payload is missing required file: ${rel_path}"
    fi
    dest_path="${STAGING_DIR}/${rel_path}"
    mkdir -p "$(dirname "${dest_path}")"
    cp -p "${payload_root}/${rel_path}" "${dest_path}"
  done

  # Remove temporary extraction/download directory inside staging before swap.
  rm -rf "${TEMP_WORK_DIR}"
  TEMP_WORK_DIR=""

  verify_staged_artifacts "${STAGING_DIR}"
  generate_sha256sums "${STAGING_DIR}" "${STAGING_DIR}/SHA256SUMS"

  local host_os host_arch doctor_ran doctor_status
  host_os="$(uname -s)"
  host_arch="$(uname -m)"
  if [[ "${SKIP_DOCTOR}" -eq 1 ]]; then
    doctor_ran="false"
    doctor_status="skipped_by_flag"
  elif [[ "${host_os}" == "Linux" && "${host_arch}" == "aarch64" ]]; then
    doctor_ran="true"
    doctor_status="pending"
  else
    doctor_ran="false"
    doctor_status="skipped_non_aarch64_linux"
  fi

  write_install_receipt \
    "${STAGING_DIR}" \
    "${prefix_abs}" \
    "${source_value}" \
    "${checksum_verified}" \
    "${checksum_source}" \
    "${doctor_ran}" \
    "${doctor_status}"

  # Atomic swap into final prefix.
  if [[ -e "${prefix_abs}" ]]; then
    BACKUP_DIR="${prefix_abs}.backup.$$"
    mv "${prefix_abs}" "${BACKUP_DIR}"
    mv "${STAGING_DIR}" "${prefix_abs}"
    STAGING_DIR=""
    rm -rf "${BACKUP_DIR}"
    BACKUP_DIR=""
  else
    mv "${STAGING_DIR}" "${prefix_abs}"
    STAGING_DIR=""
  fi

  # Clean up temporary extraction/download dir now that install is live.
  if [[ -n "${TEMP_WORK_DIR}" && -d "${TEMP_WORK_DIR}" ]]; then
    rm -rf "${TEMP_WORK_DIR}"
    TEMP_WORK_DIR=""
  fi

  if [[ "${doctor_ran}" == "true" ]]; then
    if "${prefix_abs}/bin/host-doctor" --json >/dev/null; then
      doctor_status="passed"
    else
      doctor_status="failed"
      write_install_receipt \
        "${prefix_abs}" \
        "${prefix_abs}" \
        "${source_value}" \
        "${checksum_verified}" \
        "${checksum_source}" \
        "true" \
        "${doctor_status}"
      die "host-doctor --json reported host environment issues after installation"
    fi
    write_install_receipt \
      "${prefix_abs}" \
      "${prefix_abs}" \
      "${source_value}" \
      "${checksum_verified}" \
      "${checksum_source}" \
      "true" \
      "${doctor_status}"
  fi

  if [[ "${JSON_OUTPUT}" -eq 1 ]]; then
    cat "${prefix_abs}/INSTALL_RECEIPT.json"
  else
    printf 'Installed arm-mac-kvm host stack into %s\n' "${prefix_abs}"
    printf '  SHA256SUMS:      %s/SHA256SUMS\n' "${prefix_abs}"
    printf '  INSTALL_RECEIPT: %s/INSTALL_RECEIPT.json\n' "${prefix_abs}"
    printf '  Checksums:       verified=%s\n' "${checksum_verified}"
    printf '  host-doctor:     %s\n' "${doctor_status}"
  fi
}

main "$@"
