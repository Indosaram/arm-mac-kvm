# Scripts

Reproducible host-stack build, installation, base-image preparation, patch-verification, and repository hygiene scripts live in this directory.

## Key Scripts

- `build-host-stack.sh`: Reproducible no-root/no-`.deb` build harness for the pinned Linux 16 KiB KVM kernel, headless QEMU `vmapple`, `ambrosia`, and `reims-restore` components (`--dry-run`, `--check-patches`, `--component`, `--out-dir`).
- `install-host-stack.sh`: One-stop atomic installer for the ARM64 Linux host stack (`qemu/bin/qemu-system-aarch64`, `ambrosia/ambrosia.bin`, `bin/arm-mac-kvm`, `bin/host-doctor`, `bin/arm-mac-xlate`).
  - Sources: `--from-dir <dir>`, `--from-tarball <path.tar.gz>`, or `--from-gh-run <run_id> [--repo Indosaram/arm-mac-kvm]`.
  - Options: `--prefix <dir>` (default `$HOME/host-stack`), `--checksums <SHA256SUMS>` (auto-verifies source `SHA256SUMS` and fails closed on mismatch), `--skip-doctor`, `--dry-run`, `--json`.
  - Stages into `<prefix>.staging.<pid>`, verifies checksums and executable bits, swaps atomically into `<prefix>`, writes `<prefix>/SHA256SUMS` and `<prefix>/INSTALL_RECEIPT.json`, and runs `<prefix>/bin/host-doctor --json` on `aarch64` Linux hosts unless `--skip-doctor` is set.
- `prepare-macos-base-from-tart.sh`: Converts a Tart Virtualization.framework VM directory (for example `ghcr.io/cirruslabs/macos-golden-gate-base:latest`, macOS 27.2) into `arm-mac-kvm import`-ready artifacts (`aux.img` with the 16 KiB VF header stripped, `disk.img` link/copy, parsed 64-bit hex ECID, and `prepare-receipt.json`).
- `test-prepare-macos-base-from-tart.sh`: Synthetic fixture verification suite for `prepare-macos-base-from-tart.sh`.
- `bake-ci-toolchains.sh`: Audits or installs headless macOS CI toolchains (`git`, `clang`, `rustc`/`cargo`, `zig`, `bun`) inside a running `arm-mac-kvm` VM over loopback SSH (`--check-only`, `--dry-run`, `--json`).
- `test-bake-ci-toolchains.sh`: Verification suite for `bake-ci-toolchains.sh`.
- `test-install-host-stack.sh`: End-to-end test suite for `install-host-stack.sh` (dry-run JSON, synthetic tarball install, 1-byte tamper fail-closed check, idempotent reinstall).
- `test-build-host-stack.sh`: Verification suite for `build-host-stack.sh`.
- `test-patches.sh`: Patch series validation for `patches/linux-kvm/` and `patches/qemu-vmapple/`.
- `check-hygiene.sh`: Repository SPDX license boundary, `manifests/upstreams.toml` pinning, `Cargo.lock` copyleft audit, and Apple binary/ECID/serial hygiene gate.
- `mac-pretranslate-image.sh`: Offline `arm-mac-xlate` pre-translation helper for macOS root disk images.
- `ci-tier-a-local.sh` / `ci-tier-b-kvm-e2e.sh`: Local Tier-A and 16 KiB ARM64 Linux KVM Tier-B verification harnesses.

## Quick Example

```bash
# Preview an install plan without mutating disk
scripts/install-host-stack.sh --from-gh-run <run_id> --dry-run --json

# Install from a staged tarball with automatic SHA256SUMS verification
scripts/install-host-stack.sh --from-tarball arm-mac-kvm-host-stack-arm64.tar.gz --prefix "$HOME/host-stack"

# Prepare a Tart macOS 27.2 Golden Gate VM directory for `arm-mac-kvm import`
scripts/prepare-macos-base-from-tart.sh \
  --source-dir /path/to/tart/macos-golden-gate-base/latest \
  --out-dir /tmp/macos-27.2-import \
  --name macos-27.2-base
```
