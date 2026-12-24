#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Patchset verification script for arm-mac-kvm (Linux 16K KVM & QEMU vmapple).
# Validates series completeness, GPL-2.0-only SPDX headers, unified diff syntax
# via `git apply --stat`, and optional upstream tree application via
# `git apply --check`. Also provides negative-path self-tests
# (`--corrupt-test` and `--missing-series-entry`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_LINUX=0
TARGET_QEMU=0
CORRUPT_TEST=0
MISSING_SERIES_TEST=0
UPSTREAM_TREE=""

usage() {
  cat <<'EOF'
Usage: scripts/test-patches.sh [OPTIONS]

Options:
  --linux                  Validate patches/linux-kvm/
  --qemu                   Validate patches/qemu-vmapple/
  --all                    Validate both patches/linux-kvm/ and patches/qemu-vmapple/
  --upstream-tree <dir>    Also run `git apply --check` in series order against <dir>
  --corrupt-test           Negative test: inject a malformed hunk into a temp copy,
                           verify `git apply --stat` rejects it, and exit 1
  --missing-series-entry   Negative test: omit the last patch from a temp copy of
                           series, verify completeness check rejects it, and exit 1
  --help, -h               Show this help message
EOF
}

die_usage() {
  printf 'ERROR: %s\n\n' "$1" >&2
  usage >&2
  exit 2
}

parse_args() {
  if [[ $# -eq 0 ]]; then
    TARGET_LINUX=1
    TARGET_QEMU=1
    return 0
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --linux)
        TARGET_LINUX=1
        shift
        ;;
      --qemu)
        TARGET_QEMU=1
        shift
        ;;
      --all)
        TARGET_LINUX=1
        TARGET_QEMU=1
        shift
        ;;
      --corrupt-test)
        CORRUPT_TEST=1
        shift
        ;;
      --missing-series-entry)
        MISSING_SERIES_TEST=1
        shift
        ;;
      --upstream-tree)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--upstream-tree requires a directory path"
        fi
        UPSTREAM_TREE="$2"
        shift 2
        ;;
      --upstream-tree=*)
        UPSTREAM_TREE="${1#*=}"
        if [[ -z "$UPSTREAM_TREE" ]]; then
          die_usage "--upstream-tree requires a directory path"
        fi
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        die_usage "Unknown option: $1"
        ;;
    esac
  done

  if [[ "$TARGET_LINUX" -eq 0 && "$TARGET_QEMU" -eq 0 ]]; then
    TARGET_LINUX=1
    TARGET_QEMU=1
  fi

  if [[ "$CORRUPT_TEST" -eq 1 && "$MISSING_SERIES_TEST" -eq 1 ]]; then
    die_usage "--corrupt-test and --missing-series-entry are mutually exclusive"
  fi
}

validate_patch_dir() {
  local label="$1"
  local patch_dir="$2"
  local upstream_tree="${3:-}"

  if [[ ! -d "$patch_dir" ]]; then
    printf 'FAIL [%s]: Patch directory not found: %s\n' "$label" "$patch_dir" >&2
    return 1
  fi

  local series_file="${patch_dir}/series"
  if [[ ! -f "$series_file" ]]; then
    printf 'FAIL [%s]: Missing series file: %s\n' "$label" "$series_file" >&2
    return 1
  fi

  local -a series_entries=()
  local raw_line line
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    line="${raw_line%%#*}"
    # Trim leading/trailing whitespace
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    series_entries+=("$line")
  done < "$series_file"

  local -a disk_patches=()
  local ppath
  while IFS= read -r ppath; do
    [[ -z "$ppath" ]] && continue
    disk_patches+=("$(basename "$ppath")")
  done < <(find "$patch_dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)

  local errors=0
  local entry found pfile

  # 1. Every listed patch in series must exist and not be duplicated
  if [[ "${#series_entries[@]}" -gt 0 ]]; then
    local seen=""
    for entry in "${series_entries[@]}"; do
      if [[ "$seen" == *"|${entry}|"* ]]; then
        printf 'FAIL [%s]: Duplicate entry in series: %s\n' "$label" "$entry" >&2
        errors=1
        continue
      fi
      seen="${seen}|${entry}|"

      pfile="${patch_dir}/${entry}"
      if [[ ! -f "$pfile" ]]; then
        printf 'FAIL [%s]: Patch listed in series does not exist: %s\n' "$label" "$entry" >&2
        errors=1
      fi
    done
  fi

  # 2. Every .patch file in directory must be listed in series (no orphan patches)
  if [[ "${#disk_patches[@]}" -gt 0 ]]; then
    for pfile in "${disk_patches[@]}"; do
      found=0
      if [[ "${#series_entries[@]}" -gt 0 ]]; then
        for entry in "${series_entries[@]}"; do
          if [[ "$entry" == "$pfile" ]]; then
            found=1
            break
          fi
        done
      fi
      if [[ "$found" -eq 0 ]]; then
        printf 'FAIL [%s]: Orphan patch file not listed in series: %s\n' "$label" "$pfile" >&2
        errors=1
      fi
    done
  fi

  # 3. Validate SPDX header, unified diff markers, and `git apply --stat` for each listed patch
  local -a ordered_patch_paths=()
  if [[ "${#series_entries[@]}" -gt 0 ]]; then
    for entry in "${series_entries[@]}"; do
      pfile="${patch_dir}/${entry}"
      [[ -f "$pfile" ]] || continue
      ordered_patch_paths+=("$pfile")

      if ! grep -Fq "SPDX-License-Identifier: GPL-2.0-only" < <(head -n 20 "$pfile"); then
        printf 'FAIL [%s]: Missing SPDX-License-Identifier: GPL-2.0-only header in %s\n' "$label" "$entry" >&2
        errors=1
      fi

      if ! grep -Eq '^diff --git a/.+ b/.+' "$pfile" || \
         ! grep -Eq '^--- a/.+' "$pfile" || \
         ! grep -Eq '^\+\+\+ b/.+' "$pfile" || \
         ! grep -Eq '^@@ -[0-9]+(,[0-9]+)? \+[0-9]+(,[0-9]+)? @@' "$pfile"; then
        printf 'FAIL [%s]: Missing required unified diff headers/hunks in %s\n' "$label" "$entry" >&2
        errors=1
      fi

      local stat_out
      if ! stat_out="$(git apply --stat "$pfile" 2>&1)"; then
        printf 'FAIL [%s]: git apply --stat failed for %s:\n%s\n' "$label" "$entry" "$stat_out" >&2
        errors=1
      else
        if ! grep -Eq 'file(s)? changed' <<< "$stat_out"; then
          printf 'FAIL [%s]: git apply --stat reported no file changes for %s\n' "$label" "$entry" >&2
          errors=1
        fi
      fi
    done
  fi

  # 4. Optional `git apply --check` against upstream tree in series order
  if [[ -n "$upstream_tree" && "${#ordered_patch_paths[@]}" -gt 0 && "$errors" -eq 0 ]]; then
    if [[ ! -d "$upstream_tree" ]]; then
      printf 'FAIL [%s]: Upstream tree directory not found: %s\n' "$label" "$upstream_tree" >&2
      errors=1
    else
      local check_out
      if ! check_out="$(git -C "$upstream_tree" apply --check "${ordered_patch_paths[@]}" 2>&1)"; then
        printf 'FAIL [%s]: git apply --check failed against %s:\n%s\n' "$label" "$upstream_tree" "$check_out" >&2
        errors=1
      fi
    fi
  fi

  if [[ "$errors" -ne 0 ]]; then
    return 1
  fi

  printf 'OK [%s]: verified %d patch(es) in series (%s)\n' \
    "$label" "${#ordered_patch_paths[@]}" "$patch_dir"
  return 0
}

run_corrupt_test() {
  local label="$1"
  local src_dir="$2"

  local tmpdir
  tmpdir="$(mktemp -d)"

  cp -R "${src_dir}/." "${tmpdir}/"

  local first_patch=""
  local ppath
  while IFS= read -r ppath; do
    [[ -z "$ppath" ]] && continue
    first_patch="$ppath"
    break
  done < <(find "$tmpdir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)

  if [[ -z "$first_patch" ]]; then
    rm -rf "$tmpdir"
    printf 'FAIL [%s --corrupt-test]: No .patch files found in %s\n' "$label" "$src_dir" >&2
    return 1
  fi

  # Inject a malformed unified diff hunk into the temp copy
  cat >> "$first_patch" <<'EOF'

diff --git a/arch/arm64/kvm/sys_regs.c b/arch/arm64/kvm/sys_regs.c
--- a/arch/arm64/kvm/sys_regs.c
+++ b/arch/arm64/kvm/sys_regs.c
@@ -999999,bad +999999,corrupt @@
+MALFORMED_HUNK_LINE
EOF

  printf '[corrupt-test] Validating intentionally corrupted patch copy (%s)...\n' "$(basename "$first_patch")"
  local stat_out
  if stat_out="$(git apply --stat "$first_patch" 2>&1)"; then
    rm -rf "$tmpdir"
    printf 'UNEXPECTED: git apply --stat succeeded on malformed hunk:\n%s\n' "$stat_out" >&2
    return 0
  else
    rm -rf "$tmpdir"
    printf 'EXPECTED FAILURE [%s --corrupt-test]: git apply --stat rejected malformed hunk:\n%s\n' \
      "$label" "$stat_out" >&2
    return 1
  fi
}

run_missing_series_entry_test() {
  local label="$1"
  local src_dir="$2"

  local tmpdir
  tmpdir="$(mktemp -d)"

  cp -R "${src_dir}/." "${tmpdir}/"

  local series_file="${tmpdir}/series"
  if [[ ! -f "$series_file" ]]; then
    rm -rf "$tmpdir"
    printf 'FAIL [%s --missing-series-entry]: No series file in %s\n' "$label" "$src_dir" >&2
    return 1
  fi

  local last_patch_line=""
  local raw_line trimmed
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    trimmed="${raw_line%%#*}"
    trimmed="${trimmed#"${trimmed%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    if [[ -n "$trimmed" ]]; then
      last_patch_line="$trimmed"
    fi
  done < "$series_file"

  if [[ -z "$last_patch_line" ]]; then
    rm -rf "$tmpdir"
    printf 'FAIL [%s --missing-series-entry]: No patch entries in %s/series\n' "$label" "$src_dir" >&2
    return 1
  fi

  # Rewrite temp series file omitting the last patch entry
  local tmp_series="${tmpdir}/series.tmp"
  grep -Fvx "$last_patch_line" "$series_file" > "$tmp_series" || true
  mv "$tmp_series" "$series_file"

  printf '[missing-series-entry] Validating temp copy with %s omitted from series...\n' "$last_patch_line"
  if validate_patch_dir "${label}-missing-series-test" "$tmpdir"; then
    rm -rf "$tmpdir"
    printf 'UNEXPECTED: completeness check passed despite omitting %s from series\n' "$last_patch_line" >&2
    return 0
  else
    rm -rf "$tmpdir"
    printf 'EXPECTED FAILURE [%s --missing-series-entry]: completeness check detected orphan patch %s\n' \
      "$label" "$last_patch_line" >&2
    return 1
  fi
}

main() {
  parse_args "$@"

  if [[ "$CORRUPT_TEST" -eq 1 ]]; then
    if [[ "$TARGET_LINUX" -eq 1 ]]; then
      run_corrupt_test "linux" "${REPO_ROOT}/patches/linux-kvm"
      exit $?
    fi
    if [[ "$TARGET_QEMU" -eq 1 ]]; then
      run_corrupt_test "qemu" "${REPO_ROOT}/patches/qemu-vmapple"
      exit $?
    fi
  fi

  if [[ "$MISSING_SERIES_TEST" -eq 1 ]]; then
    if [[ "$TARGET_LINUX" -eq 1 ]]; then
      run_missing_series_entry_test "linux" "${REPO_ROOT}/patches/linux-kvm"
      exit $?
    fi
    if [[ "$TARGET_QEMU" -eq 1 ]]; then
      run_missing_series_entry_test "qemu" "${REPO_ROOT}/patches/qemu-vmapple"
      exit $?
    fi
  fi

  local status=0
  if [[ "$TARGET_LINUX" -eq 1 ]]; then
    validate_patch_dir "linux" "${REPO_ROOT}/patches/linux-kvm" "$UPSTREAM_TREE" || status=1
  fi
  if [[ "$TARGET_QEMU" -eq 1 ]]; then
    validate_patch_dir "qemu" "${REPO_ROOT}/patches/qemu-vmapple" "$UPSTREAM_TREE" || status=1
  fi

  if [[ "$status" -ne 0 ]]; then
    printf 'FAIL: Patch verification failed.\n' >&2
    exit 1
  fi

  printf 'PASS: All requested patchset checks succeeded.\n'
}

main "$@"
