<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# ARM64 Generic Timer (`CNTFRQ_EL0`) Reconciliation & XNU `rtclock` Calibration Specification

## 1. Architectural Constraint: No EL2 `CNTVCT_EL0` Hardware Rescaling

Apple Silicon SoCs clock the ARM Generic Timer (`CNTVCT_EL0` / `CNTPCT_EL0`) at a nominal **24 MHz (`24,000,000` Hz)**, whereas commodity ARM64 Linux servers run at different hardware counter frequencies:

| Host Class | Nominal `CNTFRQ_EL0` | Raw Rate vs. 24 MHz | Unreconciled Wall-Clock Error |
| --- | ---: | ---: | ---: |
| Apple Silicon (M1–M4 baseline) | `24,000,000` Hz (24 MHz) | `1.000x` | `0.00%` |
| Ampere Altra / Altra Max | `25,000,000` Hz (25 MHz) | `1.042x` | `+4.17%` |
| AWS Graviton / commodity ARM64 | `50,000,000` Hz (50 MHz) | `2.083x` | `+108.33%` |
| Raspberry Pi 5 (BCM2712) | `54,000,000` Hz (54 MHz) | `2.250x` | `+125.00%` |
| AmpereOne / ARMv8.6-A 1 GHz | `1,000,000,000` Hz (1000 MHz) | `41.667x` | `+4066.67%` |

**Explicit Non-Goal — No EL2 Hardware Rescaling of `CNTVCT_EL0`:**
ARMv8-A / ARMv8.6-A EL2 virtualization provides a virtual counter offset (`CNTVOFF_EL2`) but **does not provide hardware frequency rescaling** for `CNTVCT_EL0`. Attempting to trap every guest `MRS xN, CNTVCT_EL0` read in EL2 to software-scale timestamps is prohibitively slow and breaks architectural timer comparator (`CNTV_CVAL_EL0` / `CNTV_TVAL_EL0`) semantics, while spoofing `CNTFRQ_EL0 = 24,000,000` against a faster `CNTVCT_EL0` triggers XNU watchdog panics and 2.08x–41.67x clock skew.

Accordingly, **EL2 hardware rescaling of `CNTVCT_EL0` is NOT attempted**. Reconciliation is strictly a three-layer contract:

1. **Host KVM (`patches/linux-kvm/0004-kvm-arm64-expose-host-cntfrq.patch`)**: Consistently exposes the true host `CNTFRQ_EL0` to `vmapple` guests and `KVM_GET_ONE_REG` callers, rejects mismatched `KVM_SET_ONE_REG` overrides (`-EINVAL`), and logs any mismatch against Apple's nominal `24,000,000` Hz via `kvm_arm_apple_msr_trace` (`pr_info_ratelimited`).
2. **Firmware / Device Tree (`Ambrosia` bundle generator, `crates/runner-cli/src/timer.rs`)**: Encodes the exact host `CNTFRQ_EL0` into Device Tree `timebase-frequency` and `clock-frequency` properties.
3. **Guest Kernel (`XNU` `rtclock` calibration via `Ambrosia` `Kernel > Patch` + DT)**: Initializes `rtclock` with the true host `timebase_frequency`, `rtclock_sec_divisor`, and reduced `timebase_const` (`numer` / `denom`) so `mach_absolute_time()` converts to wall-clock nanoseconds with `< 1%` drift.

---

## 2. Device Tree `timebase-frequency` & `clock-frequency` Encoding

### 2.1 Property Paths & Endianness

- **Byte Order**: Flattened Device Tree (FDT / `.dtb`) integer cells are **big-endian** (`u32::to_be_bytes()` for 32-bit cells, `u64::to_be_bytes()` for 64-bit cells).
  *(Note: Apple Device Tree (ADT) blobs consumed internally by XNU store little-endian properties; `Ambrosia` translates or injects FDT/ADT properties according to its firmware schema. This specification defines the canonical big-endian FDT cell bytes and exact integer values.)*
- **Target Properties**:
  - `timebase-frequency` on `/cpus/cpu@<N>` (and `/cpus` default if inherited): 32-bit unsigned cell (`4` bytes) for frequencies `1 <= freq <= 4,294,967,295` Hz (`u32::MAX`), or 64-bit unsigned (`8` bytes) if a future platform exceeds `u32::MAX`.
  - `clock-frequency` on `/timer` (`arm,armv8-timer` node): 32-bit unsigned cell (`4` bytes) matching `CNTFRQ_EL0` (or 64-bit `8` bytes where 64-bit cell encoding is required).
- **Zero-Frequency Rejection**: `cntfrq_hz == 0` is strictly invalid and MUST fail fast with `InvalidTimerFrequency` before emitting any Device Tree or `Ambrosia` config.

### 2.2 Exact Encodings for Supported Host Frequencies

All five reference host frequencies fit within unsigned 32-bit (`<= 0xFFFF_FFFF`), so both the primary 32-bit big-endian FDT cell and the 64-bit big-endian representation are specified below:

| Host Profile | Frequency (Hz) | Hex (`u32`) | 32-bit BE Cell (`[u8; 4]`) | 64-bit BE Cell (`[u8; 8]`) |
| --- | ---: | --- | --- | --- |
| Apple Silicon (24 MHz) | `24,000,000` | `0x016E3600` | `[0x01, 0x6E, 0x36, 0x00]` | `[0x00, 0x00, 0x00, 0x00, 0x01, 0x6E, 0x36, 0x00]` |
| Ampere Altra (25 MHz) | `25,000,000` | `0x017D7840` | `[0x01, 0x7D, 0x78, 0x40]` | `[0x00, 0x00, 0x00, 0x00, 0x01, 0x7D, 0x78, 0x40]` |
| Graviton / Commodity (50 MHz) | `50,000,000` | `0x02FAF080` | `[0x02, 0xFA, 0xF0, 0x80]` | `[0x00, 0x00, 0x00, 0x00, 0x02, 0xFA, 0xF0, 0x80]` |
| Raspberry Pi 5 (54 MHz) | `54,000,000` | `0x0337F980` | `[0x03, 0x37, 0xF9, 0x80]` | `[0x00, 0x00, 0x00, 0x00, 0x03, 0x37, 0xF9, 0x80]` |
| AmpereOne / ARMv8.6-A (1000 MHz) | `1,000,000,000` | `0x3B9ACA00` | `[0x3B, 0x9A, 0xCA, 0x00]` | `[0x00, 0x00, 0x00, 0x00, 0x3B, 0x9A, 0xCA, 0x00]` |

For arbitrary host frequencies `f > 0`:
- `dt_u32_be = (f as u32).to_be_bytes()` when `f <= u32::MAX as u64`.
- `dt_u64_be = f.to_be_bytes()` (always valid; required whenever `f > u32::MAX as u64`).

---

## 3. XNU `rtclock` Calibration Parameters

In XNU (`osfmk/arm64/rtclock.c`), `rtclock_init()` derives absolute-time-to-nanosecond conversion constants from the hardware timebase frequency (`gPEClockFrequencyInfo.timebase_frequency_hz`).

### 3.1 Definitions

Given host `CNTFRQ_EL0` frequency $f > 0$ (in Hz) and $N_{\text{sec}} = 1{,}000{,}000{,}000$ ns/s:

1. **`timebase_frequency`**:
   $$\text{timebase\_frequency} = f \quad (\text{Hz}, \texttt{u64})$$
2. **`rtclock_sec_divisor`**:
   $$\text{rtclock\_sec\_divisor} = f \quad (\text{ticks per second}, \texttt{u64})$$
3. **`timebase_const` (`numer` / `denom`)** — exact reduced rational ratio for `mach_timebase_info_data_t`:
   $$g = \gcd(1{,}000{,}000{,}000,\; f)$$
   $$\text{numer} = \frac{1{,}000{,}000{,}000}{g}, \qquad \text{denom} = \frac{f}{g}$$
4. **Nanoseconds per tick**:
   $$\text{ns\_per\_tick} = \frac{\text{numer}}{\text{denom}} = \frac{10^9}{f}$$
5. **Overflow-safe conversion formulas** (using `u128` intermediate arithmetic in Rust and 128-bit mul/div in XNU):
   $$\text{absolutetime\_to\_nanoseconds}(\text{ticks}) = \left\lfloor \frac{\text{ticks} \times \text{numer}}{\text{denom}} \right\rfloor$$
   $$\text{nanoseconds\_to\_absolutetime}(\text{ns}) = \left\lfloor \frac{\text{ns} \times \text{denom}}{\text{numer}} \right\rfloor$$

### 3.2 Precomputed Calibration Table (24 / 25 / 50 / 54 / 1000 MHz)

| Host Profile | `timebase_frequency` (Hz) | `rtclock_sec_divisor` | $\gcd(10^9, f)$ | `timebase_const.numer` | `timebase_const.denom` | `ns / tick` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Apple Silicon (24 MHz) | `24,000,000` | `24,000,000` | `8,000,000` | `125` | `3` | `41.666667` |
| Ampere Altra (25 MHz) | `25,000,000` | `25,000,000` | `25,000,000` | `40` | `1` | `40.000000` |
| Graviton / Commodity (50 MHz) | `50,000,000` | `50,000,000` | `50,000,000` | `20` | `1` | `20.000000` |
| Raspberry Pi 5 (54 MHz) | `54,000,000` | `54,000,000` | `2,000,000` | `500` | `27` | `18.518519` |
| AmpereOne (1000 MHz) | `1,000,000,000` | `1,000,000,000` | `1,000,000,000` | `1` | `1` | `1.000000` |

---

## 4. `< 1%` Wall-Clock Drift Verification Math

To verify calibration accuracy both in unit tests (`crates/runner-cli/src/timer.rs`, Todo 8) and during Tier B KVM E2E validation (`scripts/ci-tier-b-kvm-e2e.sh`, Todo 16):

### 4.1 Deterministic Mathematical Drift (Unit Test Model)

Over an observation window of $T = 60$ seconds (reference elapsed time $E_{\text{ref}} = T \cdot 10^9 = 60{,}000{,}000{,}000\text{ ns}$):

1. Hardware counter ticks elapsed on host with frequency $f$:
   $$\Delta \text{ticks} = f \cdot T$$
2. Guest wall-clock nanoseconds computed by calibrated XNU `rtclock`:
   $$E_{\text{guest}} = \left\lfloor \frac{\Delta \text{ticks} \cdot \text{numer}}{\text{denom}} \right\rfloor$$
3. Relative drift percentage:
   $$\text{drift\_pct} = \frac{|E_{\text{guest}} - E_{\text{ref}}|}{E_{\text{ref}}} \times 100\%$$
4. Pass criterion:
   $$\text{drift\_pct} < 1.0\%$$

### 4.2 Exact Verification Across All Five Reference Hosts ($T = 60\text{ s}$)

| Host Profile | $\Delta \text{ticks}$ (60 s) | $\Delta \text{ticks} \cdot \text{numer} / \text{denom}$ (ns) | Absolute Error (ns) | Simulated Drift (%) | `< 1%` Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| 24 MHz | `1,440,000,000` | `60,000,000,000` | `0` | `0.000000%` | PASS |
| 25 MHz | `1,500,000,000` | `60,000,000,000` | `0` | `0.000000%` | PASS |
| 50 MHz | `3,000,000,000` | `60,000,000,000` | `0` | `0.000000%` | PASS |
| 54 MHz | `3,240,000,000` | `60,000,000,000` | `0` | `0.000000%` | PASS |
| 1000 MHz | `60,000,000,000` | `60,000,000,000` | `0` | `0.000000%` | PASS |

For any arbitrary positive integer frequency $f > 0$ (even when $\text{denom} \nmid (\Delta \text{ticks} \cdot \text{numer})$), integer floor truncation introduces at most `< 1 ns` of error over 60 seconds (`< 1.67 \times 10^{-9}\%`), leaving the full `< 1%` budget for host scheduling jitter and SSH round-trip measurement variance during Tier B live KVM tests.

---

## 5. Consumer Contract for `crates/runner-cli/src/timer.rs` (Todo 8)

Todo 8's MIT/Apache-2.0 Rust timer generator (`crates/runner-cli/src/timer.rs`) consumes this specification with the following invariants:

- **Input validation**: Reject `cntfrq_hz == 0` with `InvalidTimerFrequency`.
- **Exact rational reduction**: Compute `numer` and `denom` using Euclidean `gcd(1_000_000_000u64, cntfrq_hz)` so `numer / denom` is always in lowest terms.
- **DT cell encoding**: Emit big-endian `[u8; 4]` (when `cntfrq_hz <= u32::MAX as u64`) and `[u8; 8]` representations for `timebase-frequency` and `clock-frequency`.
- **Ambrosia integration**: Emit `rtclock` calibration parameters alongside `Ambrosia` Device Tree overrides and masked `Kernel > Patch` descriptors (never relying on bare hardcoded byte offsets).
- **Drift self-check**: Verify `simulated_drift_pct(60) < 1.0` for all five reference frequencies (`24`, `25`, `50`, `54`, `1000` MHz).
