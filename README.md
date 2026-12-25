# arm-mac-kvm

Standalone open-source toolkit for running headless ARM64 macOS virtual machines on commodity 16 KiB-page ARM64 Linux KVM hosts.

## Workspace Layout

- `crates/host-doctor`: Host prerequisite diagnostics (16 KiB page size, `/dev/kvm`, CPU PAC/FPAC profile, `CNTFRQ_EL0`, CoW support).
- `crates/xlate`: Clean-room `arm64e` PAC-to-ARMv8.2-A binary compatibility translator and FIPS integrity bypass engine.
- `crates/runner-cli`: CLI (`arm-mac-kvm`) for image provisioning, headless KVM orchestration, CoW snapshots, file sync, and SSH execution.
- `patches/linux-kvm/`: Isolated `GPL-2.0-only` patch series for Linux ARM64 16 KiB KVM.
- `patches/qemu-vmapple/`: Isolated `GPL-2.0-only` patch series for GPU-free headless QEMU `vmapple`.
- `third_party/`: Documentation and isolation boundaries for upstream GPL/LGPL projects (`ambrosia`, `qemu-reims-vgpu`, `reims-restore`, `linux`).
- `scripts/`: Reproducible build, atomic host-stack installation, patch-verification, and repository hygiene scripts.
- `docs/`: Architecture and calibration specifications.

## Host-Stack Installation

Install the complete ARM64 Linux host stack (`qemu/bin/qemu-system-aarch64`, `ambrosia/ambrosia.bin`, `bin/arm-mac-kvm`, `bin/host-doctor`, `bin/arm-mac-xlate`) atomically with `scripts/install-host-stack.sh`:

```bash
# From a GitHub Actions workflow run (downloads arm-mac-kvm-host-stack-arm64)
scripts/install-host-stack.sh --from-gh-run <run_id> --repo Indosaram/arm-mac-kvm

# From a local tarball or staged artifact directory
scripts/install-host-stack.sh --from-tarball host-stack.tar.gz --prefix "$HOME/host-stack"
scripts/install-host-stack.sh --from-dir out/host-stack --prefix "$HOME/host-stack"

# Emit a structured dry-run install plan without mutating disk
scripts/install-host-stack.sh --from-tarball host-stack.tar.gz --dry-run --json
```

When `SHA256SUMS` is present in the source (or supplied via `--checksums <file>`), the installer verifies every file before staging and fails closed on any mismatch. On completion it writes `<prefix>/SHA256SUMS` and `<prefix>/INSTALL_RECEIPT.json`, and runs `<prefix>/bin/host-doctor --json` on `aarch64` Linux hosts (unless `--skip-doctor` is passed).

## Production CLI Commands (`arm-mac-kvm`)

- `arm-mac-kvm up [--port-forward <host:guest>] [--discard <mode>] [--disk-cache <mode>]`: Boot a headless VM instance with optional host-to-guest port forwarding, guest TRIM/discard policy, and QEMU block cache tuning.
- `arm-mac-kvm wait-ready [--probe-timeout <secs>]`: Poll the VM SSH endpoint until ready with per-probe timeout control.
- `arm-mac-kvm sync`: Synchronize project files between host and guest over SSH/rsync.
- `arm-mac-kvm reset`: Stop and reset a VM instance back to its clean base/snapshot state.
- `arm-mac-kvm gc [--prune]`: Inspect and reclaim stale VM overlays, logs, and orphaned state directories (`--prune` deletes eligible artifacts).

## Verification Matrix & Known Boundaries

- **16 KiB ARM64 Linux KVM (Verified)**: End-to-end headless boot verified on a 16 KiB-page ARM64 Linux KVM host (`-accel kvm -cpu host`) running macOS Sequoia 15.7.7 (`24G720`) with clean QEMU stderr (`qemu.stderr.log = 0 bytes`).
- **`arm-mac-xlate` & Non-PAC Bare-Metal Boundary**: `arm-mac-xlate` is verified on real macOS 15.7.7 `arm64e` binaries (`/bin/ls`, `/usr/bin/true`). Full bare-metal non-PAC ARM64 (`ID_AA64ISAR1_EL1.API/APA == 0`) guest boot remains `hardware-blocked` pending access to physical non-PAC ARM64 server hardware.
- **IPSW Provisioning Boundary**: `arm-mac-kvm restore` is verified against a synthetic IPSW contract; real Apple `.ipsw` images and the external `reims-restore` binary are user-supplied and never bundled with this repository.

## License Boundary

- **First-party Rust crates (`crates/*`)**: Dual-licensed under `MIT OR Apache-2.0` (see `LICENSE-MIT` and `LICENSE-APACHE`). Every source file carries an explicit `SPDX-License-Identifier: MIT OR Apache-2.0` header. No GPL/LGPL source code or crate dependencies are permitted inside `crates/`.
- **Upstream kernel and QEMU patches (`patches/linux-kvm/`, `patches/qemu-vmapple/`)**: Licensed strictly under `GPL-2.0-only` (see the `LICENSE` file in each patch directory) and maintained in separate commits from `crates/`.
- **External GPL/LGPL tools (`third_party/`)**: Never statically linked into `crates/*`; invoked strictly across subprocess boundaries or built via pinned upstream fetches.
- **No proprietary Apple artifacts**: This repository never stores or distributes Apple binaries, IPSW files, kernelcaches, `dyld_shared_cache` images, or real Mac identities.
