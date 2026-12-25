#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Provision or audit headless macOS CI build toolchains (Rust stable, Zig 0.16.0,
# Bun, git, and Xcode Command Line Tools) inside a running `arm-mac-kvm` VM over
# loopback SSH. Designed for macOS 27.2+ headless CI runners (such as ferryx CI).

set -euo pipefail

VM_NAME=""
STATE_DIR=""
SSH_USER="admin"
IDENTITY=""
ZIG_VERSION="0.16.0"
CHECK_ONLY=0
DRY_RUN=0
JSON_OUT=0
ARM_MAC_KVM_BIN="${ARM_MAC_KVM_BIN:-arm-mac-kvm}"

usage() {
  cat <<'EOF'
Usage: scripts/bake-ci-toolchains.sh --vm <instance-name> [options]

Required:
  --vm <name>               Running `arm-mac-kvm` VM instance name

Options:
  --state-dir <dir>         Override `arm-mac-kvm` state directory
  --user <ssh-user>         Guest SSH username (default: admin)
  --identity <key-path>     Optional SSH private key path
  --zig-version <ver>       Zig version to install/verify (default: 0.16.0)
  --check-only              Audit installed toolchains without installing anything
  --dry-run                 Emit the planned guest provisioning script without connecting
  --json                    Emit machine-readable JSON plan/output
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vm)
      VM_NAME="${2:-}"
      shift 2
      ;;
    --state-dir)
      STATE_DIR="${2:-}"
      shift 2
      ;;
    --user)
      SSH_USER="${2:-}"
      shift 2
      ;;
    --identity)
      IDENTITY="${2:-}"
      shift 2
      ;;
    --zig-version)
      ZIG_VERSION="${2:-}"
      shift 2
      ;;
    --check-only)
      CHECK_ONLY=1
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

if [[ -z "$VM_NAME" ]]; then
  echo "error: --vm is required" >&2
  usage >&2
  exit 2
fi

if [[ ! "$VM_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "error: invalid --vm name '$VM_NAME'" >&2
  exit 2
fi

if [[ ! "$ZIG_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: invalid --zig-version '$ZIG_VERSION' (expected X.Y.Z)" >&2
  exit 2
fi

EXEC_ARGS=("$ARM_MAC_KVM_BIN" exec)
if [[ -n "$STATE_DIR" ]]; then
  EXEC_ARGS+=(--state-dir "$STATE_DIR")
fi
EXEC_ARGS+=(--user "$SSH_USER")
if [[ -n "$IDENTITY" ]]; then
  EXEC_ARGS+=(--identity "$IDENTITY")
fi
EXEC_ARGS+=("$VM_NAME" --)

# shellcheck disable=SC2016
GUEST_AUDIT_SCRIPT='
export PATH="$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
printf "macos_version=%s\n" "$(sw_vers -productVersion 2>/dev/null || echo unknown)"
printf "macos_build=%s\n" "$(sw_vers -buildVersion 2>/dev/null || echo unknown)"
printf "arch=%s\n" "$(uname -m)"
for tool in git clang rustc cargo zig bun; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf "%s=%s\n" "$tool" "$(command -v "$tool")"
  else
    printf "%s=MISSING\n" "$tool"
  fi
done
'

GUEST_INSTALL_SCRIPT="set -euo pipefail
export PATH=\"\$HOME/.cargo/bin:\$HOME/.bun/bin:\$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:\$PATH\"
mkdir -p \"\$HOME/.local/bin\"
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
fi
if ! command -v bun >/dev/null 2>&1; then
  curl -fsSL https://bun.sh/install | bash
fi
if ! command -v zig >/dev/null 2>&1; then
  ZIG_TAR=\"zig-aarch64-macos-${ZIG_VERSION}.tar.xz\"
  TMP_ZIG=\$(mktemp -d)
  curl -fsSL \"https://ziglang.org/download/${ZIG_VERSION}/\${ZIG_TAR}\" -o \"\${TMP_ZIG}/\${ZIG_TAR}\"
  tar -xf \"\${TMP_ZIG}/\${ZIG_TAR}\" -C \"\$HOME/.local\"
  ln -sfn \"\$HOME/.local/zig-aarch64-macos-${ZIG_VERSION}/zig\" \"\$HOME/.local/bin/zig\"
  rm -rf \"\${TMP_ZIG}\"
fi
${GUEST_AUDIT_SCRIPT}"

MODE="install"
REMOTE_SCRIPT="$GUEST_INSTALL_SCRIPT"
if (( CHECK_ONLY == 1 )); then
  MODE="check-only"
  REMOTE_SCRIPT="$GUEST_AUDIT_SCRIPT"
fi

if (( DRY_RUN == 1 )); then
  if (( JSON_OUT == 1 )); then
    python3 - "$VM_NAME" "$SSH_USER" "$ZIG_VERSION" "$MODE" "$STATE_DIR" <<'PYEOF'
import json, sys
print(json.dumps({
    "status": "dry-run",
    "vm": sys.argv[1],
    "ssh_user": sys.argv[2],
    "zig_version": sys.argv[3],
    "mode": sys.argv[4],
    "state_dir": sys.argv[5] or None,
    "toolchains": ["git", "clang", "rustc", "cargo", "zig", "bun"],
}, indent=2))
PYEOF
  else
    echo "[dry-run] Would run '${MODE}' toolchain script on VM '${VM_NAME}' (user=${SSH_USER}, zig=${ZIG_VERSION})"
  fi
  exit 0
fi

"${EXEC_ARGS[@]}" "bash -lc $(printf '%q' "$REMOTE_SCRIPT")"
