#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Reproducible host-stack build harness for arm-mac-kvm.
# Reads pinned upstream commits from manifests/upstreams.toml, verifies patches,
# and builds the Linux 16K KVM kernel, headless QEMU vmapple, ambrosia, and
# reims-restore into an isolated output directory with build-receipt.json.
# Never requires root/sudo and never emits .deb packages (D4=A).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/manifests/upstreams.toml"

DRY_RUN=0
CHECK_PATCHES=0
COMPONENT="all"
OUT_DIR="out/host-stack"
JOBS=""

usage() {
  cat <<'EOF'
Usage: scripts/build-host-stack.sh [OPTIONS]

Build (or emit a dry-run JSON plan for) the pinned arm-mac-kvm host stack
without root privileges or .deb packaging.

Options:
  --dry-run                    Emit a deterministic JSON build plan to stdout
                               without fetching or compiling.
  --component <name>           Component to plan/build:
                               linux | qemu | ambrosia | reims-restore | all
                               (default: all)
  --check-patches              Validate patches/linux-kvm/*.patch and
                               patches/qemu-vmapple/*.patch (SPDX headers,
                               series entries, and git apply --stat syntax).
  --out-dir <dir>              Output directory for artifacts and
                               build-receipt.json (default: out/host-stack).
  --jobs <n>                   Parallel build jobs (default: host CPU count).
  --help, -h                   Show this help message and exit.
EOF
}

die_usage() {
  local msg="$1"
  printf 'ERROR: %s\n\n' "$msg" >&2
  usage >&2
  exit 2
}

detect_jobs() {
  if [[ -n "$JOBS" ]]; then
    printf '%s\n' "$JOBS"
    return
  fi
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu
  else
    printf '4\n'
  fi
}

validate_component() {
  case "$1" in
    linux|qemu|ambrosia|reims-restore|all)
      return 0
      ;;
    *)
      die_usage "Invalid component: '$1' (expected one of: linux, qemu, ambrosia, reims-restore, all)"
      ;;
  esac
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --check-patches)
        CHECK_PATCHES=1
        shift
        ;;
      --component)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--component requires a value"
        fi
        COMPONENT="$2"
        shift 2
        ;;
      --component=*)
        COMPONENT="${1#*=}"
        if [[ -z "$COMPONENT" ]]; then
          die_usage "--component requires a value"
        fi
        shift
        ;;
      --out-dir)
        if [[ $# -lt 2 || -z "${2:-}" ]]; then
          die_usage "--out-dir requires a directory path"
        fi
        OUT_DIR="$2"
        shift 2
        ;;
      --out-dir=*)
        OUT_DIR="${1#*=}"
        if [[ -z "$OUT_DIR" ]]; then
          die_usage "--out-dir requires a directory path"
        fi
        shift
        ;;
      --jobs)
        if [[ $# -lt 2 || ! "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
          die_usage "--jobs requires a positive integer"
        fi
        JOBS="$2"
        shift 2
        ;;
      --jobs=*)
        JOBS="${1#*=}"
        if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
          die_usage "--jobs requires a positive integer"
        fi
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

  validate_component "$COMPONENT"
}

check_manifest_exists() {
  if [[ ! -f "$MANIFEST_PATH" ]]; then
    printf 'ERROR: Upstream manifest not found at %s\n' "$MANIFEST_PATH" >&2
    exit 1
  fi
}

# Read a field for an upstream key from manifests/upstreams.toml via python3 tomllib.
manifest_get() {
  local upstream_key="$1"
  local field="$2"
  python3 - "$MANIFEST_PATH" "$upstream_key" "$field" <<'PY'
import re
import sys
import tomllib

manifest_path, upstream_key, field = sys.argv[1:4]
with open(manifest_path, "rb") as fh:
    data = tomllib.load(fh)

upstreams = data.get("upstream", {})
if upstream_key not in upstreams:
    sys.stderr.write(f"ERROR: Missing [upstream.{upstream_key}] in {manifest_path}\n")
    sys.exit(1)

entry = upstreams[upstream_key]
commit = entry.get("commit", "")
if not re.fullmatch(r"[0-9a-f]{40}", commit):
    sys.stderr.write(
        f"ERROR: [upstream.{upstream_key}] commit '{commit}' is not a 40-char lowercase hex SHA\n"
    )
    sys.exit(1)

val = entry.get(field, "")
if val is None:
    val = ""
sys.stdout.write(str(val))
PY
}

# Validate patches/linux-kvm/*.patch and patches/qemu-vmapple/*.patch (and series files).
run_check_patches() {
  local quiet="${1:-0}"
  python3 - "$REPO_ROOT" "$COMPONENT" "$quiet" <<'PY'
import glob
import os
import subprocess
import sys

repo_root, component, quiet_flag = sys.argv[1:4]
quiet = quiet_flag == "1"

patch_dirs = []
if component in ("all", "linux"):
    patch_dirs.append(("linux", os.path.join(repo_root, "patches", "linux-kvm")))
if component in ("all", "qemu"):
    patch_dirs.append(("qemu", os.path.join(repo_root, "patches", "qemu-vmapple")))
if component in ("all", "reims-restore"):
    reims_dir = os.path.join(repo_root, "patches", "reims-restore")
    if os.path.isdir(reims_dir):
        patch_dirs.append(("reims-restore", reims_dir))

errors = []
checked = 0

for name, pdir in patch_dirs:
    if not os.path.isdir(pdir):
        errors.append(f"Missing patch directory for {name}: {pdir}")
        continue

    series_path = os.path.join(pdir, "series")
    series_entries = []
    if os.path.isfile(series_path):
        with open(series_path, "r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, start=1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patch_file = os.path.join(pdir, line)
                if not os.path.isfile(patch_file):
                    errors.append(
                        f"{series_path}:{lineno}: referenced patch does not exist: {line}"
                    )
                else:
                    series_entries.append(patch_file)

    discovered = sorted(glob.glob(os.path.join(pdir, "*.patch")))
    if series_entries:
        missing_from_series = set(discovered) - set(series_entries)
        for extra in sorted(missing_from_series):
            errors.append(
                f"Patch file not listed in {series_path}: {os.path.basename(extra)}"
            )
        targets = series_entries
    else:
        targets = discovered

    for pfile in targets:
        checked += 1
        with open(pfile, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        head_lines = content.splitlines()[:20]
        if not any("SPDX-License-Identifier: GPL-2.0-only" in ln for ln in head_lines):
            errors.append(
                f"Missing 'SPDX-License-Identifier: GPL-2.0-only' header in {pfile}"
            )
        res = subprocess.run(
            ["git", "apply", "--stat", pfile],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            errors.append(
                f"git apply --stat failed for {pfile}: {res.stderr.strip()}"
            )

if errors:
    for err in errors:
        sys.stderr.write(f"PATCH CHECK ERROR: {err}\n")
    sys.exit(1)

if not quiet:
    sys.stdout.write(
        f"Patch check passed ({checked} patch file(s) validated across {len(patch_dirs)} directory(ies)).\n"
    )
PY
}

emit_dry_run_plan() {
  local jobs_val
  jobs_val="$(detect_jobs)"

  python3 - "$REPO_ROOT" "$MANIFEST_PATH" "$COMPONENT" "$OUT_DIR" "$jobs_val" <<'PY'
import glob
import json
import os
import re
import sys
import tomllib

repo_root, manifest_path, selected_component, out_dir, jobs_str = sys.argv[1:6]
jobs = int(jobs_str)

with open(manifest_path, "rb") as fh:
    manifest = tomllib.load(fh)

upstreams = manifest.get("upstream", {})
required_keys = ["linux", "qemu_vmapple", "ambrosia", "reims_vgpu"]
for key in required_keys:
    if key not in upstreams:
        sys.stderr.write(f"ERROR: Missing [upstream.{key}] in {manifest_path}\n")
        sys.exit(1)
    sha = upstreams[key].get("commit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        sys.stderr.write(
            f"ERROR: Invalid 40-char commit SHA for [upstream.{key}]: {sha!r}\n"
        )
        sys.exit(1)


def list_patches(rel_dir: str) -> list[str]:
    abs_dir = os.path.join(repo_root, rel_dir)
    if not os.path.isdir(abs_dir):
        return []
    series_path = os.path.join(abs_dir, "series")
    if os.path.isfile(series_path):
        entries = []
        with open(series_path, "r", encoding="utf-8") as sfh:
            for raw in sfh:
                line = raw.strip()
                if line and not line.startswith("#"):
                    entries.append(os.path.join(rel_dir, line))
        if entries:
            return entries
    return sorted(
        os.path.relpath(p, repo_root)
        for p in glob.glob(os.path.join(abs_dir, "*.patch"))
    )


out_dir_norm = out_dir.rstrip("/") or "out/host-stack"
receipt_path = f"{out_dir_norm}/build-receipt.json"
work_dir = f"{out_dir_norm}/work"

linux_u = upstreams["linux"]
qemu_u = upstreams["qemu_vmapple"]
ambrosia_u = upstreams["ambrosia"]
reims_u = upstreams["reims_vgpu"]

linux_patches = list_patches(linux_u.get("patch_dir", "patches/linux-kvm"))
qemu_patches = list_patches(qemu_u.get("patch_dir", "patches/qemu-vmapple"))
reims_patches = list_patches("patches/reims-restore")

all_components = {
    "linux": {
        "upstream_key": "linux",
        "url": linux_u["url"],
        "ref": linux_u["ref"],
        "commit": linux_u["commit"],
        "license": linux_u["license"],
        "boundary": linux_u["boundary"],
        "patch_dir": linux_u.get("patch_dir", "patches/linux-kvm"),
        "patches": linux_patches,
        "kernel_config": [
            "CONFIG_ARM64_16K_PAGES=y",
            "CONFIG_KVM=y",
            "CONFIG_VFIO=y",
            "CONFIG_VIRTIO=y",
        ],
        "commands": [
            f"mkdir -p {work_dir}/linux && cd {work_dir}/linux && git init && git fetch --depth 1 {linux_u['url']} {linux_u['commit']} && git checkout FETCH_HEAD",
            "git apply --check <patches/linux-kvm/*.patch> && git apply <patches/linux-kvm/*.patch>",
            "make ARCH=arm64 defconfig",
            "./scripts/config --enable ARM64_16K_PAGES --enable KVM --enable VFIO --enable VIRTIO",
            "make ARCH=arm64 olddefconfig",
            f"make ARCH=arm64 -j{jobs} Image",
        ],
        "artifacts": [
            f"{out_dir_norm}/linux/Image",
            f"{out_dir_norm}/linux/kernel.config",
        ],
    },
    "qemu": {
        "upstream_key": "qemu_vmapple",
        "url": qemu_u["url"],
        "ref": qemu_u["ref"],
        "commit": qemu_u["commit"],
        "license": qemu_u["license"],
        "boundary": qemu_u["boundary"],
        "patch_dir": qemu_u.get("patch_dir", "patches/qemu-vmapple"),
        "patches": qemu_patches,
        "configure_flags": [
            "--target-list=aarch64-softmmu",
            "--disable-gtk",
            "--disable-sdl",
            "--disable-opengl",
            "--disable-virglrenderer",
            "--disable-rutabaga-gfx",
            "--disable-vnc",
            "--disable-spice",
            "--disable-docs",
            "--enable-slirp",
        ],
        "commands": [
            f"mkdir -p {work_dir}/qemu && cd {work_dir}/qemu && git init && git fetch --depth 1 {qemu_u['url']} {qemu_u['commit']} && git checkout FETCH_HEAD",
            "git apply --check <patches/qemu-vmapple/*.patch> && git apply <patches/qemu-vmapple/*.patch>",
            f"./configure --target-list=aarch64-softmmu --disable-gtk --disable-sdl --disable-opengl --disable-virglrenderer --disable-rutabaga-gfx --disable-vnc --disable-spice --disable-docs --enable-slirp --prefix={out_dir_norm}/qemu",
            f"ninja -C build -j{jobs} qemu-system-aarch64",
        ],
        "artifacts": [
            f"{out_dir_norm}/qemu/bin/qemu-system-aarch64",
        ],
    },
    "ambrosia": {
        "upstream_key": "ambrosia",
        "url": ambrosia_u["url"],
        "ref": ambrosia_u["ref"],
        "commit": ambrosia_u["commit"],
        "license": ambrosia_u["license"],
        "boundary": ambrosia_u["boundary"],
        "patches": [],
        "commands": [
            f"mkdir -p {work_dir}/ambrosia && cd {work_dir}/ambrosia && git init && git fetch --depth 1 {ambrosia_u['url']} {ambrosia_u['commit']} && git checkout FETCH_HEAD",
            f"make image && cargo build --release -p ambrosia-bundle -j {jobs}",
        ],
        "artifacts": [
            f"{out_dir_norm}/ambrosia/ambrosia.bin",
            f"{out_dir_norm}/ambrosia/ambrosia-bundle",
        ],
    },
    "reims-restore": {
        "upstream_key": "reims_vgpu",
        "url": reims_u["url"],
        "ref": reims_u["ref"],
        "commit": reims_u["commit"],
        "license": reims_u["license"],
        "boundary": reims_u["boundary"],
        "patches": reims_patches,
        "commands": [
            f"mkdir -p {work_dir}/reims-restore && cd {work_dir}/reims-restore && git init && git fetch --depth 1 {reims_u['url']} {reims_u['commit']} && git checkout FETCH_HEAD",
            f"cd crates/reims-restore && cargo build --release --locked -j {jobs}",
            f"cd crates/reims-ctl && cargo build --release --locked -j {jobs} (headless standalone workspace, Vulkan/SDL3/metal2vulkan excluded)",
        ],
        "artifacts": [
            f"{out_dir_norm}/reims-restore/reims-ctl",
        ],
    },
}

if selected_component == "all":
    selected_order = ["linux", "qemu", "ambrosia", "reims-restore"]
else:
    selected_order = [selected_component]

plan = {
    "schema_version": 1,
    "mode": "dry-run",
    "manifest": "manifests/upstreams.toml",
    "selected_component": selected_component,
    "out_dir": out_dir_norm,
    "build_receipt": receipt_path,
    "jobs": jobs,
    "requires_sudo": False,
    "deb_packaging": False,
    "pinned_commits": {
        "linux": linux_u["commit"],
        "qemu_vmapple": qemu_u["commit"],
        "ambrosia": ambrosia_u["commit"],
        "reims_vgpu": reims_u["commit"],
    },
    "components": {name: all_components[name] for name in selected_order},
}

json.dump(plan, sys.stdout, indent=2)
sys.stdout.write("\n")
PY
}

pinned_git_fetch() {
  local dest_dir="$1"
  local url="$2"
  local commit="$3"

  rm -rf "$dest_dir"
  mkdir -p "$dest_dir"
  (
    cd "$dest_dir"
    git init -q
    git fetch --depth 1 "$url" "$commit"
    git checkout -q FETCH_HEAD
    local actual_sha
    actual_sha="$(git rev-parse HEAD)"
    if [[ "$actual_sha" != "$commit" ]]; then
      printf 'ERROR: Checked-out commit %s does not match pinned %s\n' "$actual_sha" "$commit" >&2
      exit 1
    fi
  )
}

apply_patch_series() {
  local src_dir="$1"
  local patch_dir="$2"

  if [[ ! -d "$patch_dir" ]]; then
    return 0
  fi

  local -a patches=()
  local series_file="${patch_dir}/series"
  if [[ -f "$series_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line#"${line%%[![:space:]]*}"}"
      line="${line%"${line##*[![:space:]]}"}"
      if [[ -z "$line" || "$line" == \#* ]]; then
        continue
      fi
      patches+=("${patch_dir}/${line}")
    done < "$series_file"
  else
    while IFS= read -r pfile; do
      [[ -n "$pfile" ]] && patches+=("$pfile")
    done < <(find "$patch_dir" -maxdepth 1 -type f -name '*.patch' | sort)
  fi

  if [[ ${#patches[@]} -eq 0 ]]; then
    return 0
  fi

  local p
  for p in "${patches[@]}"; do
    printf 'Applying patch: %s\n' "$p" >&2
    git -C "$src_dir" apply --check "$p"
    git -C "$src_dir" apply "$p"
  done
}

build_linux() {
  local work_dir="$1"
  local out_abs="$2"
  local jobs="$3"
  local url commit src_dir
  url="$(manifest_get linux url)"
  commit="$(manifest_get linux commit)"
  src_dir="${work_dir}/linux"

  printf '[linux] Fetching pinned commit %s...\n' "$commit" >&2
  pinned_git_fetch "$src_dir" "$url" "$commit"
  apply_patch_series "$src_dir" "${REPO_ROOT}/patches/linux-kvm"

  (
    cd "$src_dir"
    make ARCH=arm64 defconfig
    ./scripts/config \
      --enable ARM64_16K_PAGES \
      --enable KVM \
      --enable VFIO \
      --enable VIRTIO
    make ARCH=arm64 olddefconfig

    local sym
    for sym in CONFIG_ARM64_16K_PAGES=y CONFIG_KVM=y CONFIG_VFIO=y CONFIG_VIRTIO=y; do
      if ! grep -qx "$sym" .config; then
        printf 'ERROR: Required kernel config symbol missing after olddefconfig: %s\n' "$sym" >&2
        exit 1
      fi
    done

    make ARCH=arm64 -j"$jobs" Image
  )

  mkdir -p "${out_abs}/linux"
  cp "${src_dir}/arch/arm64/boot/Image" "${out_abs}/linux/Image"
  cp "${src_dir}/.config" "${out_abs}/linux/kernel.config"
}

build_qemu() {
  local work_dir="$1"
  local out_abs="$2"
  local jobs="$3"
  local url commit src_dir
  url="$(manifest_get qemu_vmapple url)"
  commit="$(manifest_get qemu_vmapple commit)"
  src_dir="${work_dir}/qemu"

  printf '[qemu] Fetching pinned commit %s...\n' "$commit" >&2
  pinned_git_fetch "$src_dir" "$url" "$commit"
  apply_patch_series "$src_dir" "${REPO_ROOT}/patches/qemu-vmapple"

  (
    cd "$src_dir"
    ./configure \
      --target-list=aarch64-softmmu \
      --disable-gtk \
      --disable-sdl \
      --disable-opengl \
      --disable-virglrenderer \
      --disable-rutabaga-gfx \
      --disable-vnc \
      --disable-spice \
      --disable-docs \
      --enable-slirp \
      --enable-gnutls \
      --prefix="${out_abs}/qemu"
    if command -v ninja >/dev/null 2>&1 && [[ -f build/build.ninja ]]; then
      ninja -C build -j"$jobs" qemu-system-aarch64
    else
      make -j"$jobs"
    fi
  )

  mkdir -p "${out_abs}/qemu/bin"
  if [[ -f "${src_dir}/build/qemu-system-aarch64" ]]; then
    cp "${src_dir}/build/qemu-system-aarch64" "${out_abs}/qemu/bin/qemu-system-aarch64"
  elif [[ -f "${src_dir}/qemu-system-aarch64" ]]; then
    cp "${src_dir}/qemu-system-aarch64" "${out_abs}/qemu/bin/qemu-system-aarch64"
  else
    printf 'ERROR: Built qemu-system-aarch64 binary not found\n' >&2
    exit 1
  fi

  local machines
  machines="$("${out_abs}/qemu/bin/qemu-system-aarch64" -machine help)"
  if ! grep -qw vmapple <<< "$machines"; then
    printf 'ERROR: Built qemu-system-aarch64 is missing the vmapple machine type\n' >&2
    exit 1
  fi
}

build_ambrosia() {
  local work_dir="$1"
  local out_abs="$2"
  local jobs="$3"
  local url commit src_dir
  url="$(manifest_get ambrosia url)"
  commit="$(manifest_get ambrosia commit)"
  src_dir="${work_dir}/ambrosia"

  printf '[ambrosia] Fetching pinned commit %s...\n' "$commit" >&2
  pinned_git_fetch "$src_dir" "$url" "$commit"

  mkdir -p "${out_abs}/ambrosia"
  (
    cd "$src_dir"
    if [[ -f Makefile ]]; then
      make image
      if [[ -f target/ambrosia.bin ]]; then
        cp target/ambrosia.bin "${out_abs}/ambrosia/ambrosia.bin"
      fi
    fi
    if [[ -f Cargo.toml ]]; then
      if [[ -d crates/ambrosia-bundle ]]; then
        cargo build --release --locked -p ambrosia-bundle -j "$jobs"
      else
        cargo build --release -j "$jobs"
      fi
      find target/release -maxdepth 1 -type f -perm -111 -exec cp {} "${out_abs}/ambrosia/" \;
    fi
    if [[ ! -f "${out_abs}/ambrosia/ambrosia.bin" ]] && [[ -z "$(ls -A "${out_abs}/ambrosia")" ]]; then
      printf 'ERROR: No ambrosia firmware or binary artifacts produced\n' >&2
      exit 1
    fi
  )
}

build_reims_restore() {
  local work_dir="$1"
  local out_abs="$2"
  local jobs="$3"
  local url commit src_dir
  url="$(manifest_get reims_vgpu url)"
  commit="$(manifest_get reims_vgpu commit)"
  src_dir="${work_dir}/reims-restore"

  printf '[reims-restore] Fetching pinned commit %s...\n' "$commit" >&2
  pinned_git_fetch "$src_dir" "$url" "$commit"
  apply_patch_series "$src_dir" "${REPO_ROOT}/patches/reims-restore"

  mkdir -p "${out_abs}/reims-restore"
  (
    if [[ -f "${src_dir}/crates/reims-restore/Cargo.toml" ]]; then
      # Build standalone reims-restore library + reims-ctl CLI workspaces without
      # pulling in the root reims-vgpu SDL3/Vulkan/metal2vulkan graphics stack.
      (cd "${src_dir}/crates/reims-restore" && cargo build --release --locked -j "$jobs")
      if [[ -f "${src_dir}/crates/reims-ctl/Cargo.toml" ]]; then
        (cd "${src_dir}/crates/reims-ctl" && cargo build --release --locked -j "$jobs")
        if [[ -x "${src_dir}/crates/reims-ctl/target/release/reims-ctl" ]]; then
          cp "${src_dir}/crates/reims-ctl/target/release/reims-ctl" "${out_abs}/reims-restore/reims-ctl"
        fi
      fi
    elif [[ -f "${src_dir}/Cargo.toml" ]]; then
      cd "$src_dir"
      cargo build --release -j "$jobs"
      find target/release -maxdepth 1 -type f -perm -111 -exec cp {} "${out_abs}/reims-restore/" \;
    else
      printf 'ERROR: Unsupported build system in reims-vgpu checkout\n' >&2
      exit 1
    fi
  )
}

write_build_receipt() {
  local out_abs="$1"
  local selected_component="$2"
  local receipt_file="${out_abs}/build-receipt.json"

  python3 - "$REPO_ROOT" "$MANIFEST_PATH" "$out_abs" "$selected_component" "$receipt_file" <<'PY'
import datetime
import glob
import hashlib
import json
import os
import platform
import sys
import tomllib

repo_root, manifest_path, out_abs, selected_component, receipt_file = sys.argv[1:6]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_artifacts(subdir: str) -> list[dict[str, str]]:
    root = os.path.join(out_abs, subdir)
    results = []
    if not os.path.isdir(root):
        return results
    for dirpath, _, filenames in os.walk(root):
        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            if os.path.isfile(fpath):
                results.append(
                    {
                        "path": os.path.relpath(fpath, out_abs),
                        "sha256": sha256_file(fpath),
                    }
                )
    return results


def collect_patches(rel_dir: str) -> list[dict[str, str]]:
    abs_dir = os.path.join(repo_root, rel_dir)
    if not os.path.isdir(abs_dir):
        return []
    entries = []
    for pfile in sorted(glob.glob(os.path.join(abs_dir, "*.patch"))):
        entries.append(
            {
                "path": os.path.relpath(pfile, repo_root),
                "sha256": sha256_file(pfile),
            }
        )
    return entries


with open(manifest_path, "rb") as fh:
    manifest = tomllib.load(fh)

upstreams = manifest["upstream"]
mapping = {
    "linux": ("linux", "patches/linux-kvm"),
    "qemu": ("qemu_vmapple", "patches/qemu-vmapple"),
    "ambrosia": ("ambrosia", ""),
    "reims-restore": ("reims_vgpu", "patches/reims-restore"),
}

selected = (
    ["linux", "qemu", "ambrosia", "reims-restore"]
    if selected_component == "all"
    else [selected_component]
)

components_receipt = {}
for comp in selected:
    ukey, pdir = mapping[comp]
    u = upstreams[ukey]
    components_receipt[comp] = {
        "upstream_key": ukey,
        "url": u["url"],
        "ref": u["ref"],
        "commit": u["commit"],
        "license": u["license"],
        "boundary": u["boundary"],
        "patches": collect_patches(pdir) if pdir else [],
        "artifacts": collect_artifacts(comp),
    }

receipt = {
    "schema_version": 1,
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "host": {
        "system": platform.system(),
        "machine": platform.machine(),
        "release": platform.release(),
    },
    "requires_sudo": False,
    "deb_packaging": False,
    "manifest": {
        "path": "manifests/upstreams.toml",
        "sha256": sha256_file(manifest_path),
    },
    "selected_component": selected_component,
    "components": components_receipt,
}

os.makedirs(out_abs, exist_ok=True)
with open(receipt_file, "w", encoding="utf-8") as fh:
    json.dump(receipt, fh, indent=2)
    fh.write("\n")

sys.stdout.write(f"Wrote build receipt: {receipt_file}\n")
PY
}

main() {
  parse_args "$@"
  check_manifest_exists

  if [[ "$CHECK_PATCHES" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
    run_check_patches 0
    exit 0
  fi

  if [[ "$CHECK_PATCHES" -eq 1 && "$DRY_RUN" -eq 1 ]]; then
    run_check_patches 1
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    emit_dry_run_plan
    exit 0
  fi

  run_check_patches 1

  local jobs_val out_abs work_dir
  jobs_val="$(detect_jobs)"
  if [[ "$OUT_DIR" == /* ]]; then
    out_abs="$OUT_DIR"
  else
    out_abs="${REPO_ROOT}/${OUT_DIR}"
  fi
  work_dir="${out_abs}/work"
  mkdir -p "$out_abs" "$work_dir"

  case "$COMPONENT" in
    all)
      build_linux "$work_dir" "$out_abs" "$jobs_val"
      build_qemu "$work_dir" "$out_abs" "$jobs_val"
      build_ambrosia "$work_dir" "$out_abs" "$jobs_val"
      build_reims_restore "$work_dir" "$out_abs" "$jobs_val"
      ;;
    linux)
      build_linux "$work_dir" "$out_abs" "$jobs_val"
      ;;
    qemu)
      build_qemu "$work_dir" "$out_abs" "$jobs_val"
      ;;
    ambrosia)
      build_ambrosia "$work_dir" "$out_abs" "$jobs_val"
      ;;
    reims-restore)
      build_reims_restore "$work_dir" "$out_abs" "$jobs_val"
      ;;
  esac

  write_build_receipt "$out_abs" "$COMPONENT"
  rm -rf "$work_dir"
}

main "$@"
