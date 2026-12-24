# Third-Party Upstream Isolation Boundary

This directory documents the strict license and process-isolation boundary between first-party `MIT OR Apache-2.0` Rust crates in `crates/` and upstream copyleft (`GPL`/`LGPL`) components.

## Upstream Components

- **`linux`** (`GPL-2.0-only`): Pinned ARM64 Linux kernel source fetched and built externally by `scripts/build-host-stack.sh`, patched exclusively via `patches/linux-kvm/`.
- **`qemu-reims-vgpu`** (`GPL-2.0-only` / QEMU mixed GPL/LGPL): Pinned QEMU `vmapple` fork built externally with `--disable-vulkan --disable-gtk --disable-sdl` and patched exclusively via `patches/qemu-vmapple/`. Invoked by `runner-cli` strictly as a subprocess (`qemu-system-aarch64`).
- **`ambrosia`** (`GPL`): Headless boot firmware/bundle tool built externally from a pinned commit. `runner-cli` generates configuration manifests only and never links or copies `ambrosia` source code.
- **`reims-restore`** (`GPL`/`LGPL` upstream boundary): macOS IPSW restore utility built externally and invoked strictly as a subprocess from `runner-cli` during Linux-side image provisioning.

## Rules

1. Never vendor, copy, or link upstream copyleft source code into `crates/*`.
2. Never add GPL/LGPL Cargo crates as dependencies of `crates/*`.
3. Never commit Apple proprietary binaries, IPSWs, kernelcaches, or `dyld_shared_cache` files here or anywhere in this repository.
