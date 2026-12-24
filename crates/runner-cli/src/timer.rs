// SPDX-License-Identifier: MIT OR Apache-2.0

//! ARM64 Generic Timer (`CNTFRQ_EL0`) reconciliation and XNU `rtclock`
//! calibration parameter generator.
//!
//! Implements the specification in `docs/timer-calibration.md`:
//! - Rejects `0 Hz` host timer frequencies with [`TimerError::InvalidTimerFrequency`].
//! - Computes exact reduced rational `timebase_const` (`numer` / `denom`) via
//!   Euclidean GCD against `1,000,000,000` ns/s.
//! - Encodes Flattened Device Tree (FDT) big-endian `timebase-frequency` and
//!   `clock-frequency` cells (`[u8; 4]` when `<= u32::MAX` and `[u8; 8]` always).
//! - Verifies `< 1.0%` simulated wall-clock drift over a 60-second window.

use std::fmt;

/// Nanoseconds per second (`10^9`).
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Nominal Apple Silicon (M1–M4) `CNTFRQ_EL0` frequency: 24 MHz.
pub const APPLE_SILICON_FREQ_HZ: u64 = 24_000_000;

/// Ampere Altra / Altra Max `CNTFRQ_EL0` frequency: 25 MHz.
pub const AMPERE_ALTRA_FREQ_HZ: u64 = 25_000_000;

/// AWS Graviton / commodity ARM64 `CNTFRQ_EL0` frequency: 50 MHz.
pub const GRAVITON_FREQ_HZ: u64 = 50_000_000;

/// Raspberry Pi 5 (BCM2712) `CNTFRQ_EL0` frequency: 54 MHz.
pub const RASPBERRY_PI_5_FREQ_HZ: u64 = 54_000_000;

/// AmpereOne / ARMv8.6-A 1 GHz `CNTFRQ_EL0` frequency: 1000 MHz.
pub const AMPERE_ONE_FREQ_HZ: u64 = 1_000_000_000;

/// Maximum permitted simulated wall-clock drift percentage (`< 1.0%`).
pub const MAX_DRIFT_PCT: f64 = 1.0;

/// Errors returned during timer calibration generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerError {
    /// Host `CNTFRQ_EL0` frequency is invalid (e.g. `0 Hz`).
    InvalidTimerFrequency(u64),
}

impl fmt::Display for TimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTimerFrequency(hz) => {
                write!(
                    f,
                    "invalid host CNTFRQ_EL0 timer frequency: {hz} Hz (must be > 0)"
                )
            }
        }
    }
}

impl std::error::Error for TimerError {}

/// Known commodity ARM64 and Apple Silicon host timer profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTimerProfile {
    /// Apple Silicon nominal 24 MHz (`24,000,000` Hz).
    AppleSilicon24Mhz,
    /// Ampere Altra / Altra Max 25 MHz (`25,000,000` Hz).
    AmpereAltra25Mhz,
    /// AWS Graviton / commodity ARM64 50 MHz (`50,000,000` Hz).
    Graviton50Mhz,
    /// Raspberry Pi 5 (BCM2712) 54 MHz (`54,000,000` Hz).
    RaspberryPi554Mhz,
    /// AmpereOne / ARMv8.6-A 1000 MHz (`1,000,000,000` Hz).
    AmpereOne1000Mhz,
    /// Any other valid non-zero host `CNTFRQ_EL0` frequency.
    Custom(u64),
}

impl HostTimerProfile {
    /// Classifies a non-zero host `CNTFRQ_EL0` frequency into a known profile.
    #[must_use]
    pub const fn from_hz(hz: u64) -> Self {
        match hz {
            APPLE_SILICON_FREQ_HZ => Self::AppleSilicon24Mhz,
            AMPERE_ALTRA_FREQ_HZ => Self::AmpereAltra25Mhz,
            GRAVITON_FREQ_HZ => Self::Graviton50Mhz,
            RASPBERRY_PI_5_FREQ_HZ => Self::RaspberryPi554Mhz,
            AMPERE_ONE_FREQ_HZ => Self::AmpereOne1000Mhz,
            other => Self::Custom(other),
        }
    }

    /// Returns a human-readable profile identifier suitable for TOML comments and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AppleSilicon24Mhz => "apple-silicon-24mhz",
            Self::AmpereAltra25Mhz => "ampere-altra-25mhz",
            Self::Graviton50Mhz => "graviton-50mhz",
            Self::RaspberryPi554Mhz => "raspberry-pi-5-54mhz",
            Self::AmpereOne1000Mhz => "ampere-one-1000mhz",
            Self::Custom(_) => "custom-arm64",
        }
    }
}

/// Complete Device Tree and XNU `rtclock` calibration parameters for a host `CNTFRQ_EL0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerCalibration {
    /// True host `CNTFRQ_EL0` frequency in Hz.
    pub cntfrq_hz: u64,
    /// XNU `gPEClockFrequencyInfo.timebase_frequency_hz`.
    pub timebase_frequency: u64,
    /// XNU `rtclock_sec_divisor` (ticks per second).
    pub rtclock_sec_divisor: u64,
    /// Reduced `mach_timebase_info_data_t.numer` (`10^9 / gcd(10^9, f)`).
    pub numer: u64,
    /// Reduced `mach_timebase_info_data_t.denom` (`f / gcd(10^9, f)`).
    pub denom: u64,
    /// 32-bit big-endian FDT cell bytes when `cntfrq_hz <= u32::MAX`.
    pub dt_u32_be: Option<[u8; 4]>,
    /// 64-bit big-endian FDT cell bytes (always valid).
    pub dt_u64_be: [u8; 8],
}

impl TimerCalibration {
    /// Builds a validated [`TimerCalibration`] for the given host `CNTFRQ_EL0` frequency in Hz.
    ///
    /// # Errors
    /// Returns [`TimerError::InvalidTimerFrequency`] when `cntfrq_hz == 0`.
    pub fn new(cntfrq_hz: u64) -> Result<Self, TimerError> {
        if cntfrq_hz == 0 {
            return Err(TimerError::InvalidTimerFrequency(0));
        }

        let g = gcd_u64(NS_PER_SEC, cntfrq_hz);
        let numer = NS_PER_SEC / g;
        let denom = cntfrq_hz / g;

        let dt_u32_be = u32::try_from(cntfrq_hz).ok().map(u32::to_be_bytes);
        let dt_u64_be = cntfrq_hz.to_be_bytes();

        Ok(Self {
            cntfrq_hz,
            timebase_frequency: cntfrq_hz,
            rtclock_sec_divisor: cntfrq_hz,
            numer,
            denom,
            dt_u32_be,
            dt_u64_be,
        })
    }

    /// Returns the classified [`HostTimerProfile`] for this calibration.
    #[must_use]
    pub const fn host_profile(&self) -> HostTimerProfile {
        HostTimerProfile::from_hz(self.cntfrq_hz)
    }

    /// Returns `true` when the host runs at Apple's nominal 24 MHz timer frequency.
    #[must_use]
    pub const fn is_apple_nominal(&self) -> bool {
        self.cntfrq_hz == APPLE_SILICON_FREQ_HZ
    }

    /// Returns the canonical FDT `timebase-frequency` cell bytes (4-byte BE if
    /// `<= u32::MAX`, otherwise 8-byte BE).
    #[must_use]
    pub fn dt_timebase_frequency_bytes(&self) -> Vec<u8> {
        match self.dt_u32_be {
            Some(bytes) => bytes.to_vec(),
            None => self.dt_u64_be.to_vec(),
        }
    }

    /// Returns the canonical FDT `clock-frequency` cell bytes for `/timer`
    /// (`arm,armv8-timer`), matching `timebase-frequency`.
    #[must_use]
    pub fn dt_clock_frequency_bytes(&self) -> Vec<u8> {
        self.dt_timebase_frequency_bytes()
    }

    /// Returns nanoseconds per tick (`numer / denom`).
    #[must_use]
    pub fn ns_per_tick(&self) -> f64 {
        self.numer as f64 / self.denom as f64
    }

    /// Converts hardware counter ticks (`CNTVCT_EL0`) to nanoseconds using
    /// overflow-safe 128-bit intermediate arithmetic, matching XNU `rtclock`.
    #[must_use]
    pub fn absolutetime_to_nanoseconds(&self, ticks: u64) -> u64 {
        let ns = (u128::from(ticks) * u128::from(self.numer)) / u128::from(self.denom);
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    /// Converts nanoseconds to hardware counter ticks using overflow-safe
    /// 128-bit intermediate arithmetic.
    #[must_use]
    pub fn nanoseconds_to_absolutetime(&self, ns: u64) -> u64 {
        let ticks = (u128::from(ns) * u128::from(self.denom)) / u128::from(self.numer);
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }

    /// Computes the deterministic simulated wall-clock drift percentage over
    /// `duration_secs` seconds per `docs/timer-calibration.md` Section 4.1.
    #[must_use]
    pub fn simulated_drift_pct(&self, duration_secs: u64) -> f64 {
        if duration_secs == 0 {
            return 0.0;
        }

        let ref_ns = u128::from(duration_secs) * u128::from(NS_PER_SEC);
        let delta_ticks = u128::from(self.cntfrq_hz) * u128::from(duration_secs);
        let guest_ns = (delta_ticks * u128::from(self.numer)) / u128::from(self.denom);
        let abs_err = guest_ns.abs_diff(ref_ns);

        (abs_err as f64 / ref_ns as f64) * 100.0
    }

    /// Formats the 32-bit big-endian cell as an uppercase `0x` hex string when representable.
    #[must_use]
    pub fn dt_u32_hex(&self) -> Option<String> {
        self.dt_u32_be
            .map(|b| format!("0x{:08X}", u32::from_be_bytes(b)))
    }

    /// Formats the 64-bit big-endian cell as an uppercase `0x` hex string.
    #[must_use]
    pub fn dt_u64_hex(&self) -> String {
        format!("0x{:016X}", u64::from_be_bytes(self.dt_u64_be))
    }
}

/// Computes the greatest common divisor using the Euclidean algorithm.
#[must_use]
pub const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod timer_calibration_tests {
    use super::*;

    #[test]
    fn timer_calibration_rejects_zero_hz() {
        let err = TimerCalibration::new(0).expect_err("0 Hz must fail fast");
        assert_eq!(err, TimerError::InvalidTimerFrequency(0));
        assert!(err.to_string().contains("0 Hz"));
    }

    #[test]
    fn timer_calibration_reference_dt_encodings_and_rtclock_params() {
        struct Case {
            hz: u64,
            profile: HostTimerProfile,
            numer: u64,
            denom: u64,
            be32: [u8; 4],
            be64: [u8; 8],
            hex32: &'static str,
        }

        let cases = [
            Case {
                hz: APPLE_SILICON_FREQ_HZ,
                profile: HostTimerProfile::AppleSilicon24Mhz,
                numer: 125,
                denom: 3,
                be32: [0x01, 0x6E, 0x36, 0x00],
                be64: [0x00, 0x00, 0x00, 0x00, 0x01, 0x6E, 0x36, 0x00],
                hex32: "0x016E3600",
            },
            Case {
                hz: AMPERE_ALTRA_FREQ_HZ,
                profile: HostTimerProfile::AmpereAltra25Mhz,
                numer: 40,
                denom: 1,
                be32: [0x01, 0x7D, 0x78, 0x40],
                be64: [0x00, 0x00, 0x00, 0x00, 0x01, 0x7D, 0x78, 0x40],
                hex32: "0x017D7840",
            },
            Case {
                hz: GRAVITON_FREQ_HZ,
                profile: HostTimerProfile::Graviton50Mhz,
                numer: 20,
                denom: 1,
                be32: [0x02, 0xFA, 0xF0, 0x80],
                be64: [0x00, 0x00, 0x00, 0x00, 0x02, 0xFA, 0xF0, 0x80],
                hex32: "0x02FAF080",
            },
            Case {
                hz: RASPBERRY_PI_5_FREQ_HZ,
                profile: HostTimerProfile::RaspberryPi554Mhz,
                numer: 500,
                denom: 27,
                be32: [0x03, 0x37, 0xF9, 0x80],
                be64: [0x00, 0x00, 0x00, 0x00, 0x03, 0x37, 0xF9, 0x80],
                hex32: "0x0337F980",
            },
            Case {
                hz: AMPERE_ONE_FREQ_HZ,
                profile: HostTimerProfile::AmpereOne1000Mhz,
                numer: 1,
                denom: 1,
                be32: [0x3B, 0x9A, 0xCA, 0x00],
                be64: [0x00, 0x00, 0x00, 0x00, 0x3B, 0x9A, 0xCA, 0x00],
                hex32: "0x3B9ACA00",
            },
        ];

        for c in cases {
            let cal = TimerCalibration::new(c.hz).expect("reference frequency must be valid");
            assert_eq!(cal.cntfrq_hz, c.hz);
            assert_eq!(cal.timebase_frequency, c.hz);
            assert_eq!(cal.rtclock_sec_divisor, c.hz);
            assert_eq!(cal.host_profile(), c.profile);
            assert_eq!(cal.numer, c.numer);
            assert_eq!(cal.denom, c.denom);
            assert_eq!(gcd_u64(cal.numer, cal.denom), 1);
            assert_eq!(cal.dt_u32_be, Some(c.be32));
            assert_eq!(cal.dt_u64_be, c.be64);
            assert_eq!(cal.dt_timebase_frequency_bytes(), c.be32.to_vec());
            assert_eq!(cal.dt_clock_frequency_bytes(), c.be32.to_vec());
            assert_eq!(cal.dt_u32_hex().as_deref(), Some(c.hex32));

            let drift = cal.simulated_drift_pct(60);
            assert!(
                drift < MAX_DRIFT_PCT,
                "60s simulated drift for {} Hz was {}% (must be < 1.0%)",
                c.hz,
                drift
            );
            assert_eq!(cal.absolutetime_to_nanoseconds(c.hz * 60), 60 * NS_PER_SEC);
        }
    }

    #[test]
    fn timer_calibration_arbitrary_and_64bit_frequencies() {
        // Non-standard 19.2 MHz and prime 33_333_337 Hz
        for hz in [19_200_000u64, 33_333_337u64, 62_500_000u64] {
            let cal = TimerCalibration::new(hz).expect("non-zero frequency must succeed");
            assert_eq!(cal.host_profile(), HostTimerProfile::Custom(hz));
            assert_eq!(gcd_u64(cal.numer, cal.denom), 1);
            assert!(cal.dt_u32_be.is_some());
            assert!(cal.simulated_drift_pct(60) < MAX_DRIFT_PCT);
        }

        // Frequency exceeding u32::MAX uses 64-bit BE cell encoding
        let high_hz = 5_000_000_000u64;
        let cal = TimerCalibration::new(high_hz).expect("64-bit frequency must succeed");
        assert_eq!(cal.dt_u32_be, None);
        assert_eq!(cal.dt_u32_hex(), None);
        assert_eq!(cal.dt_u64_be, high_hz.to_be_bytes());
        assert_eq!(
            cal.dt_timebase_frequency_bytes(),
            high_hz.to_be_bytes().to_vec()
        );
        assert_eq!(cal.numer, 1);
        assert_eq!(cal.denom, 5);
        assert!(cal.simulated_drift_pct(60) < MAX_DRIFT_PCT);
    }

    #[test]
    fn timer_calibration_roundtrip_ns_and_ticks() {
        let cal = TimerCalibration::new(RASPBERRY_PI_5_FREQ_HZ).unwrap();
        let ticks_10s = 10 * RASPBERRY_PI_5_FREQ_HZ;
        let ns_10s = cal.absolutetime_to_nanoseconds(ticks_10s);
        assert_eq!(ns_10s, 10 * NS_PER_SEC);
        assert_eq!(cal.nanoseconds_to_absolutetime(ns_10s), ticks_10s);
        assert!((cal.ns_per_tick() - (500.0 / 27.0)).abs() < 1e-12);
    }
}
