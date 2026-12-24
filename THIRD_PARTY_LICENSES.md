# Third-Party Licenses and Clean-Room Boundary Audit

This document records the verified license, pinned commit, and isolation boundary for every external upstream referenced or built by `arm-mac-kvm`.

## First-Party License

All first-party Rust crates (`crates/host-doctor`, `crates/xlate`, `crates/runner-cli`), build/audit scripts (`scripts/`), manifests (`manifests/`), and documentation (`docs/`) in this repository are dual-licensed under:

- **MIT License** (`LICENSE-MIT`)
- **Apache License, Version 2.0** (`LICENSE-APACHE`)

SPDX identifier: `MIT OR Apache-2.0`.

## Pinned Upstreams (`manifests/upstreams.toml`)

Every upstream dependency is pinned to a verified 40-character commit SHA in `manifests/upstreams.toml` and kept strictly outside `crates/*`.

| Upstream | Repository | Pinned Commit | Verified License (SPDX) | Isolation Boundary |
| --- | --- | --- | --- | --- |
| `linux` | `https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git` (`linux-6.12.y`) | `013075f5de70b3c9e3d12bd3fd15e18faad91552` | `GPL-2.0-only` | **External patch build**: fetched and compiled outside `crates/` by `scripts/build-host-stack.sh`. Local patches live exclusively in `patches/linux-kvm/` with `GPL-2.0-only` `LICENSE` and SPDX headers. |
| `qemu_vmapple` | `https://github.com/steelbrain/qemu-reims-vgpu.git` | `e9fa1f66f0d47c74b6766e1b8b87ad7c2a9394d5` | `GPL-2.0-only` (QEMU whole-program; mixed GPL/LGPL/BSD components) | **External patch build + subprocess**: compiled externally with `--disable-vulkan --disable-gtk --disable-sdl`, patched exclusively via `patches/qemu-vmapple/`, and invoked by `runner-cli` strictly as an external subprocess (`qemu-system-aarch64`). |
| `ambrosia` | `https://github.com/steelbrain/ambrosia.git` | `5b9d585d43e1d4994b1f448d16812374df630656` | `GPL-2.0-or-later OR LGPL-3.0-or-later` | **External build + config-only**: compiled externally as a standalone firmware/bundle binary. `runner-cli` generates configuration manifests only and never links or copies `ambrosia` source code. |
| `reims_vgpu` (`reims-restore`) | `https://github.com/steelbrain/reims-vgpu.git` | `10aa4ec0c2a07796e112b852b6e0b176bf8fe979` | `GPL-2.0-or-later OR LGPL-3.0-or-later` | **Subprocess-only**: `reims-restore` is built externally and invoked strictly as an external subprocess during Linux IPSW restore. Never linked as a Rust crate or C library; Vulkan/vGPU runtime is omitted in headless mode. |
| `asahi_macos_kvm_ref` | `https://github.com/steelbrain/experiment-macOS-arm64-on-asahi-linux-arm64.git` | `cb6aba8ccfb74a0f50b540c0ab78dddee365f2b2` | `NOASSERTION` (no root `LICENSE` file) | **Reference-only**: consulted strictly for high-level KVM/vmapple architectural findings. Zero source code, scripts, or patches are copied from this repository. |

## Clean-Room Architecture Boundary

### `Cam396/ProjectMalum` (Architectural Reference Only)

- **Repository**: `https://github.com/Cam396/ProjectMalum`
- **Upstream License**: `MIT`
- **Boundary**: **Architectural reference only — zero code copied.**
  - `crates/xlate` is implemented strictly clean-room in `MIT OR Apache-2.0` Rust from public ARMv8.3-A / ARMv8.6-A `FEAT_PAuth` ISA encoding specifications and Apple's open-source Mach-O (`<mach-o/loader.h>`) and `dyld` (`dyld_cache_format.h`) format definitions.
  - No source code, instruction lookup tables, or binary patch payloads are copied verbatim from `Cam396/ProjectMalum`.

### Copyleft & Commit Isolation Rules

1. **No copyleft contamination in `crates/*`**: All Rust files under `crates/` must carry `SPDX-License-Identifier: MIT OR Apache-2.0`, and `Cargo.lock` must contain zero copyleft (`GPL`/`LGPL`/`AGPL`) crate dependencies.
2. **Isolated patch directories**: Kernel and QEMU patches reside exclusively in `patches/linux-kvm/` and `patches/qemu-vmapple/`, each carrying its own `GPL-2.0-only` `LICENSE` file and `SPDX-License-Identifier: GPL-2.0-only` header on every `.patch` file.
3. **Separated git commits**: Commits modifying `GPL-2.0-only` patches under `patches/` are never combined with commits modifying `MIT OR Apache-2.0` Rust code under `crates/`.
4. **Zero Apple proprietary binaries or real hardware identities**: No Apple IPSWs, kernelcaches, `AVPBooter`/`iBoot`, `dyld_shared_cache`, Mach-O/Img4 binaries, or real Mac ECIDs/serial numbers may ever be committed to this repository.

## Automated Enforcement

All rules above are enforced automatically by `scripts/check-hygiene.sh`.
