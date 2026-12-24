// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone `arm-mac-xlate` CLI for clean-room `arm64e` Mach-O and `dyld_shared_cache`
//! translation plus masked `corecrypto` FIPS `__TEXT_EXEC` integrity bypass.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use xlate::dyld::{
    DEFAULT_CHUNK_SIZE, DyldTranslateOptions, is_dyld_shared_cache_magic, translate_dyld_cache_file,
};
use xlate::error::XlateError;
use xlate::fips::{FipsPatchSite, FipsProfile, apply_fips_bypass, bytes_to_hex};
use xlate::macho::{
    FAT_CIGAM, FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC_64, TranslationStats, translate_macho_in_place,
};

const USAGE: &str = "\
arm-mac-xlate — Clean-room arm64e PAC-to-ARMv8.2-A & corecrypto FIPS translator

USAGE:
  arm-mac-xlate --input <path> --output <path> [OPTIONS]

OPTIONS:
  --input <path>               Input Mach-O binary or dyld_shared_cache file (required)
  --output <path>              Output path for translated binary/cache (required)
  --profile <macos-27.2.1|auto>
                               Target macOS profile for FIPS pattern matching (default: auto)
  --report <json>              Write JSON translation audit report to <json>
  --fips-bypass                Enable masked corecrypto FIPS __TEXT_EXEC integrity bypass
  -h, --help                   Show this help message and exit
  -V, --version                Show version and exit
";

#[derive(Debug)]
struct CliArgs {
    input: PathBuf,
    output: PathBuf,
    profile: FipsProfile,
    report: Option<PathBuf>,
    fips_bypass: bool,
}

enum ParseOutcome {
    Run(CliArgs),
    Help,
    Version,
}

fn parse_args<I>(mut iter: I) -> Result<ParseOutcome, String>
where
    I: Iterator<Item = String>,
{
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut profile = FipsProfile::Auto;
    let mut report: Option<PathBuf> = None;
    let mut fips_bypass = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--input" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --input".to_string())?;
                input = Some(PathBuf::from(val));
            }
            "--output" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --output".to_string())?;
                output = Some(PathBuf::from(val));
            }
            "--profile" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --profile".to_string())?;
                profile = FipsProfile::parse(&val).map_err(|e| e.to_string())?;
            }
            "--report" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --report".to_string())?;
                report = Some(PathBuf::from(val));
            }
            "--fips-bypass" => {
                fips_bypass = true;
            }
            unknown => {
                return Err(format!(
                    "unrecognized argument '{unknown}' (run with --help for usage)"
                ));
            }
        }
    }

    let input = input.ok_or_else(|| "missing required argument --input <path>".to_string())?;
    let output = output.ok_or_else(|| "missing required argument --output <path>".to_string())?;

    Ok(ParseOutcome::Run(CliArgs {
        input,
        output,
        profile,
        report,
        fips_bypass,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    DyldSharedCache,
    MachO,
}

fn detect_input_format(path: &Path) -> Result<InputFormat, XlateError> {
    let mut file = File::open(path)?;
    let mut head = [0u8; 16];
    let n = file.read(&mut head)?;
    if n < 4 {
        return Err(XlateError::MalformedMachO(format!(
            "input file '{}' is too small ({n} bytes) to identify format",
            path.display()
        )));
    }
    if is_dyld_shared_cache_magic(&head[..n]) {
        return Ok(InputFormat::DyldSharedCache);
    }

    let magic_le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let magic_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    if magic_le == MH_MAGIC_64
        || magic_be == FAT_MAGIC
        || magic_le == FAT_CIGAM
        || magic_be == FAT_MAGIC_64
    {
        return Ok(InputFormat::MachO);
    }

    Err(XlateError::MalformedMachO(format!(
        "unrecognized binary format in '{}': magic le=0x{magic_le:08x} be=0x{magic_be:08x}",
        path.display()
    )))
}

fn run(args: CliArgs) -> Result<(), XlateError> {
    let format = detect_input_format(&args.input)?;

    let report_json = match format {
        InputFormat::DyldSharedCache => {
            let options = DyldTranslateOptions {
                chunk_size: DEFAULT_CHUNK_SIZE,
                profile: args.profile,
                fips_bypass: args.fips_bypass,
            };
            let report = translate_dyld_cache_file(&args.input, &args.output, options)?;
            report.to_json()
        }
        InputFormat::MachO => {
            let mut bytes = fs::read(&args.input)?;
            let byte_len = bytes.len() as u64;
            let stats = translate_macho_in_place(&mut bytes)?;
            let fips_sites = if args.fips_bypass {
                apply_fips_bypass(&mut bytes, 0, args.profile)?
            } else {
                Vec::new()
            };
            if let Some(parent) = args.output.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&args.output, &bytes)?;
            format_macho_report_json(&args, &stats, &fips_sites, byte_len)
        }
    };

    if let Some(report_path) = &args.report {
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(report_path, report_json)?;
    }

    Ok(())
}

fn format_macho_report_json(
    args: &CliArgs,
    stats: &TranslationStats,
    fips_sites: &[FipsPatchSite],
    bytes_streamed: u64,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"format\": \"mach-o\",\n");
    out.push_str(&format!(
        "  \"input\": \"{}\",\n",
        json_escape(&args.input.display().to_string())
    ));
    out.push_str(&format!(
        "  \"output\": \"{}\",\n",
        json_escape(&args.output.display().to_string())
    ));
    out.push_str(&format!("  \"profile\": \"{}\",\n", args.profile.as_str()));
    out.push_str(&format!(
        "  \"fips_bypass_enabled\": {},\n",
        args.fips_bypass
    ));
    out.push_str(&format!(
        "  \"slices_translated\": {},\n",
        stats.slices_translated
    ));
    out.push_str(&format!(
        "  \"sections_scanned\": {},\n",
        stats.sections_scanned
    ));
    out.push_str(&format!(
        "  \"instructions_scanned\": {},\n",
        stats.instructions_scanned
    ));
    out.push_str(&format!(
        "  \"instructions_rewritten\": {},\n",
        stats.instructions_rewritten
    ));
    out.push_str("  \"pac_rewrites\": {\n");
    out.push_str(&format!("    \"data_1src\": {},\n", stats.pac_data_1src));
    out.push_str(&format!("    \"hint\": {},\n", stats.pac_hint));
    out.push_str(&format!("    \"generic_auth\": {},\n", stats.pac_ga));
    out.push_str(&format!("    \"branch\": {},\n", stats.pac_branch));
    out.push_str(&format!("    \"return\": {},\n", stats.pac_return));
    out.push_str(&format!("    \"load\": {}\n", stats.pac_load));
    out.push_str("  },\n");
    out.push_str(&format!(
        "  \"fips_sites_patched\": {},\n",
        fips_sites.len()
    ));
    out.push_str("  \"fips_sites\": [");
    if !fips_sites.is_empty() {
        out.push('\n');
        for (i, site) in fips_sites.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"offset\": {},\n", site.offset));
            out.push_str(&format!(
                "      \"profile\": \"{}\",\n",
                json_escape(&site.profile)
            ));
            out.push_str(&format!(
                "      \"signature\": \"{}\",\n",
                json_escape(&site.signature)
            ));
            out.push_str(&format!(
                "      \"matched_hex\": \"{}\",\n",
                bytes_to_hex(&site.matched_bytes)
            ));
            out.push_str(&format!(
                "      \"patched_hex\": \"{}\"\n",
                bytes_to_hex(&site.patched_bytes)
            ));
            if i + 1 < fips_sites.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ");
    }
    out.push_str("],\n");
    out.push_str(&format!("  \"bytes_streamed\": {},\n", bytes_streamed));
    out.push_str(&format!(
        "  \"subtype_downgraded\": {},\n",
        stats.subtype_downgraded
    ));
    out.push_str(&format!(
        "  \"signature_invalidated\": {}\n",
        stats.signature_invalidated
    ));
    out.push_str("}\n");
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(ParseOutcome::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version) => {
            println!("arm-mac-xlate {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(args)) => match run(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("arm-mac-xlate: error: {err}");
                ExitCode::from(1)
            }
        },
        Err(msg) => {
            eprintln!("arm-mac-xlate: {msg}");
            eprintln!("\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
