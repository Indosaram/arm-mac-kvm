// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-dependency JSON serialization helpers for `host-doctor`.

use crate::{CheckResult, DoctorReport};

/// Escapes a string slice into a valid JSON string literal (including quotes).
pub(crate) fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_string(value: Option<&str>) -> String {
    match value {
        Some(s) => json_string(s),
        None => "null".to_string(),
    }
}

fn json_opt_u64(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

fn json_opt_usize(value: Option<usize>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

fn format_check(check: &CheckResult) -> String {
    format!(
        "    {{\n      \"id\": {},\n      \"name\": {},\n      \"status\": {},\n      \"observed\": {},\n      \"expected\": {},\n      \"message\": {},\n      \"remediation\": {}\n    }}",
        json_string(&check.id),
        json_string(&check.name),
        json_string(check.status.as_str()),
        json_string(&check.observed),
        json_string(&check.expected),
        json_string(&check.message),
        json_opt_string(check.remediation.as_deref()),
    )
}

/// Serializes a [`DoctorReport`] to pretty-printed JSON using only `std`.
pub(crate) fn report_to_json(report: &DoctorReport) -> String {
    let checks_json: Vec<String> = report.checks.iter().map(format_check).collect();
    format!(
        "{{\n  \"status\": {},\n  \"arch\": {},\n  \"os\": {},\n  \"page_size_bytes\": {},\n  \"kvm_accessible\": {},\n  \"cntfrq_hz\": {},\n  \"pac_profile\": {},\n  \"xlate_profile\": {},\n  \"xlate_required\": {},\n  \"qemu_vmapple_available\": {},\n  \"cow_supported\": {},\n  \"checks\": [\n{}\n  ]\n}}",
        json_string(report.status.as_str()),
        json_string(&report.arch),
        json_string(&report.os),
        json_opt_usize(report.page_size_bytes),
        report.kvm_accessible,
        json_opt_u64(report.cntfrq_hz),
        json_string(report.pac_profile.as_str()),
        json_string(&report.xlate_profile),
        report.xlate_required,
        report.qemu_vmapple_available,
        report.cow_supported,
        checks_json.join(",\n"),
    )
}
