#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Self-contained verification suite for scripts/bake-ci-toolchains.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BAKE_SCRIPT="${SCRIPT_DIR}/bake-ci-toolchains.sh"

echo "[1/3] Dry-run JSON install plan..."
PLAN_JSON="$("$BAKE_SCRIPT" --vm golden-gate-27.2 --zig-version 0.16.0 --dry-run --json)"
python3 - "$PLAN_JSON" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "dry-run", d
assert d["vm"] == "golden-gate-27.2", d
assert d["zig_version"] == "0.16.0", d
assert d["mode"] == "install", d
assert "zig" in d["toolchains"] and "bun" in d["toolchains"] and "cargo" in d["toolchains"], d
PYEOF

echo "[2/3] Dry-run JSON check-only plan..."
CHECK_JSON="$("$BAKE_SCRIPT" --vm golden-gate-27.2 --check-only --dry-run --json)"
python3 - "$CHECK_JSON" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["mode"] == "check-only", d
PYEOF

echo "[3/3] Negative test: reject invalid zig version..."
if "$BAKE_SCRIPT" --vm golden-gate-27.2 --zig-version "bad;rm" --dry-run >/dev/null 2>&1; then
  echo "error: expected rejection of invalid zig version" >&2
  exit 1
fi

echo "PASS: test-bake-ci-toolchains.sh (3/3)"
