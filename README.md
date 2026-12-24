# arm-mac-kvm

Standalone open-source toolkit for running headless ARM64 macOS virtual machines on commodity 16 KiB-page ARM64 Linux KVM hosts.

## Workspace Layout

- `crates/host-doctor`: Host prerequisite diagnostics (16 KiB page size, `/dev/kvm`, CPU PAC/FPAC profile, `CNTFRQ_EL0`, CoW support).
- `crates/xlate`: Clean-room `arm64e` PAC-to-ARMv8.2-A binary compatibility translator and FIPS integrity bypass engine.
- `crates/runner-cli`: CLI (`arm-mac-kvm`) for image provisioning, headless KVM orchestration, CoW snapshots, and SSH execution.
- `patches/linux-kvm/`: Isolated `GPL-2.0-only` patch series for Linux ARM64 16 KiB KVM.
- `patches/qemu-vmapple/`: Isolated `GPL-2.0-only` patch series for GPU-free headless QEMU `vmapple`.
- `third_party/`: Documentation and isolation boundaries for upstream GPL/LGPL projects (`ambrosia`, `qemu-reims-vgpu`, `reims-restore`, `linux`).
- `scripts/`: Reproducible build, patch-verification, and repository hygiene scripts.
- `docs/`: Architecture and calibration specifications.

## License Boundary

- **First-party Rust crates (`crates/*`)**: Dual-licensed under `MIT OR Apache-2.0` (see `LICENSE-MIT` and `LICENSE-APACHE`). Every source file carries an explicit `SPDX-License-Identifier: MIT OR Apache-2.0` header. No GPL/LGPL source code or crate dependencies are permitted inside `crates/`.
- **Upstream kernel and QEMU patches (`patches/linux-kvm/`, `patches/qemu-vmapple/`)**: Licensed strictly under `GPL-2.0-only` (see the `LICENSE` file in each patch directory) and maintained in separate commits from `crates/`.
- **External GPL/LGPL tools (`third_party/`)**: Never statically linked into `crates/*`; invoked strictly across subprocess boundaries or built via pinned upstream fetches.
- **No proprietary Apple artifacts**: This repository never stores or distributes Apple binaries, IPSW files, kernelcaches, `dyld_shared_cache` images, or real Mac identities.
