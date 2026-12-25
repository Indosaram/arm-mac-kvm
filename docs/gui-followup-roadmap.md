<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Follow-Up Roadmap: Optional GUI / Virtual Display Support (`reims-vgpu`)

## 1. Current Scope: Headless ARM64 Linux KVM First

`arm-mac-kvm` targets **headless ARM64 Linux KVM CI runners** as its primary production workload (e.g., Rust, Zig, Bun, Tauri, and Swift CLI build/test pipelines such as `ferryx` macOS CI).

- QEMU `vmapple` launches with `-display none` and no virtual GPU device.
- Standard PCI display devices (`virtio-gpu-pci`, `VGA`, `bochs-display`, `ramfb`) are not supported by ARM64 macOS (`vmapple` XNU requires `AppleParavirtGPU`), and QEMU's upstream `apple-gfx` device depends on macOS host `ParavirtualizedGraphics.framework` (unavailable on Linux).
- Running headless minimizes boot latency, memory footprint, and crash surface on GPU-less ARM64 Linux servers (Ampere Altra, AWS Graviton, Oracle ARM).

## 2. Planned Follow-Up Work: Opt-In GUI Mode on ARM64 Linux

GUI desktop output and Metal-backed rendering on ARM64 Linux KVM remain technically feasible and are tracked as **post-headless follow-up work**, isolated behind an explicit opt-in flag (e.g., `arm-mac-kvm up --gpu reims`) so headless CI stability is never regressed.

### Target Architecture (Follow-Up)

1. **QEMU Virtual GPU Device (`third_party/qemu-reims-vgpu/`)**
   - Integrate `reims-vgpu` (`reims-graphics-pci`) into a separate opt-in QEMU build profile while preserving the GPL/LGPL subprocess isolation boundary from first-party MIT/Apache-2.0 crates.
   - Render guest Metal commands on the ARM64 Linux host via **Vulkan** (hardware GPU via Mesa/Asahi/DRM or software fallback via Lavapipe for non-realtime verification) with `/dev/udmabuf` zero-copy surface sharing where supported.
2. **Ambrosia Auxiliary Kernel Collection (KC) Injection**
   - Package the guest graphics kext bundle (`Graft`, `ReimsGraphics`, `RgfxGate` + early console module) into an `ambrosia-bundle` CPIO payload loaded at boot with SIP intact.
   - Keep headless `ambrosia.bin` boot path completely unchanged when `--gpu` is omitted.
3. **Display Access & CI Verification**
   - Expose optional loopback-only VNC/Spice display forwarding (`127.0.0.1:<port>`) once `WindowServer` initializes cleanly against `reims-graphics-pci`.
   - Enable opt-in CI suites that require a real Metal/WGPU adapter (such as `native_terminal::renderer::` or UI screenshot E2E tests) on GPU-equipped ARM64 Linux hosts.

## 3. Non-Goals for Headless CI Track

- No `WindowServer` / Screen Sharing (`ARDAgent`) enablement on GPU-less headless VMs (causes high guest load and VNC handshake timeouts without a Metal framebuffer).
- No bundling of proprietary Apple frameworks, kexts, or IPSW artifacts in this repository.
