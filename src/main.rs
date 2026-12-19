use std::path::PathBuf;
use std::process::ExitCode;

use fw_manifest_guard::demo::run_demo;
use fw_manifest_guard::model::AuditReport;
use fw_manifest_guard::rules::{to_sarif, RULES};
use fw_manifest_guard::verifier::{
    audit_directory, load_root_policy_file, verify_manifest_file, VerifyOptions,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Sarif,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run_cli(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() {
        print_usage();
        return Ok(ExitCode::from(1));
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("{}", fw_manifest_guard::VERSION);
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        "rules" => {
            if args.len() > 1 {
                return Err(format!("unexpected argument for 'rules': {}", args[1]));
            }
            let out = serde_json::to_string_pretty(RULES).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        "demo" => {
            if args.len() > 1 {
                return Err(format!("unexpected argument for 'demo': {}", args[1]));
            }
            let report = run_demo()?;
            let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{out}");
            if report.false_positives == 0
                && report.guard_missed_attacks == 0
                && report.temp_dir_cleaned
            {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        "check-root" => cmd_check_root(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "audit-dir" => cmd_audit_dir(&args[1..]),
        other => Err(format!("unknown subcommand '{other}' (run with --help)")),
    }
}

fn print_usage() {
    eprintln!(
        "fw-manifest-guard {}\n\
         Usage:\n\
           fw-manifest-guard --version\n\
           fw-manifest-guard rules\n\
           fw-manifest-guard demo\n\
           fw-manifest-guard check-root --root <path> [--format json|sarif] [--strict]\n\
           fw-manifest-guard verify --root <path> --manifest <path> [--payload-dir <dir>] [--now <epoch>] [--installed-version <semver>] [--format json|sarif] [--strict]\n\
           fw-manifest-guard audit-dir --root <path> --dir <path> [--now <epoch>] [--format json|sarif] [--strict]",
        fw_manifest_guard::VERSION
    );
}

fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_format(val: &str) -> Result<OutputFormat, String> {
    match val {
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        other => Err(format!("unsupported --format '{other}' (expected json or sarif)")),
    }
}

fn emit_report(report: &AuditReport, format: OutputFormat) -> Result<ExitCode, String> {
    let text = match format {
        OutputFormat::Json => serde_json::to_string_pretty(report).map_err(|e| e.to_string())?,
        OutputFormat::Sarif => {
            serde_json::to_string_pretty(&to_sarif(report)).map_err(|e| e.to_string())?
        }
    };
    println!("{text}");
    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn cmd_check_root(args: &[String]) -> Result<ExitCode, String> {
    let mut root_path: Option<PathBuf> = None;
    let mut format = OutputFormat::Json;
    let mut strict = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--root" => root_path = Some(PathBuf::from(take_value(args, &mut i, "--root")?)),
            "--format" => format = parse_format(take_value(args, &mut i, "--format")?)?,
            "--strict" => strict = true,
            other => return Err(format!("unknown option for check-root: {other}")),
        }
        i += 1;
    }

    let root_path = root_path.ok_or_else(|| "missing required --root <path>".to_string())?;
    let (_, findings) = load_root_policy_file(&root_path).map_err(|e| e.to_string())?;
    let report = AuditReport::new(
        "check-root",
        root_path.to_string_lossy().to_string(),
        1,
        0,
        findings,
        strict,
    );
    emit_report(&report, format)
}

fn cmd_verify(args: &[String]) -> Result<ExitCode, String> {
    let mut root_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut payload_dir: Option<PathBuf> = None;
    let mut now_epoch: Option<i64> = None;
    let mut installed_version: Option<String> = None;
    let mut format = OutputFormat::Json;
    let mut strict = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--root" => root_path = Some(PathBuf::from(take_value(args, &mut i, "--root")?)),
            "--manifest" => {
                manifest_path = Some(PathBuf::from(take_value(args, &mut i, "--manifest")?))
            }
            "--payload-dir" => {
                payload_dir = Some(PathBuf::from(take_value(args, &mut i, "--payload-dir")?))
            }
            "--now" => {
                let raw = take_value(args, &mut i, "--now")?;
                now_epoch = Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("invalid --now epoch '{raw}': {e}"))?,
                );
            }
            "--installed-version" => {
                installed_version = Some(take_value(args, &mut i, "--installed-version")?.to_string())
            }
            "--format" => format = parse_format(take_value(args, &mut i, "--format")?)?,
            "--strict" => strict = true,
            other => return Err(format!("unknown option for verify: {other}")),
        }
        i += 1;
    }

    let root_path = root_path.ok_or_else(|| "missing required --root <path>".to_string())?;
    let manifest_path =
        manifest_path.ok_or_else(|| "missing required --manifest <path>".to_string())?;

    let (root, _) = load_root_policy_file(&root_path).map_err(|e| e.to_string())?;
    let opts = VerifyOptions {
        payload_dir,
        now_epoch,
        installed_version,
    };
    let findings = verify_manifest_file(
        &root,
        &root_path.to_string_lossy(),
        &manifest_path,
        &opts,
    )
    .map_err(|e| e.to_string())?;
    let report = AuditReport::new(
        "verify",
        manifest_path.to_string_lossy().to_string(),
        1,
        0,
        findings,
        strict,
    );
    emit_report(&report, format)
}

fn cmd_audit_dir(args: &[String]) -> Result<ExitCode, String> {
    let mut root_path: Option<PathBuf> = None;
    let mut dir_path: Option<PathBuf> = None;
    let mut now_epoch: Option<i64> = None;
    let mut format = OutputFormat::Json;
    let mut strict = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--root" => root_path = Some(PathBuf::from(take_value(args, &mut i, "--root")?)),
            "--dir" => dir_path = Some(PathBuf::from(take_value(args, &mut i, "--dir")?)),
            "--now" => {
                let raw = take_value(args, &mut i, "--now")?;
                now_epoch = Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("invalid --now epoch '{raw}': {e}"))?,
                );
            }
            "--format" => format = parse_format(take_value(args, &mut i, "--format")?)?,
            "--strict" => strict = true,
            other => return Err(format!("unknown option for audit-dir: {other}")),
        }
        i += 1;
    }

    let root_path = root_path.ok_or_else(|| "missing required --root <path>".to_string())?;
    let dir_path = dir_path.ok_or_else(|| "missing required --dir <path>".to_string())?;

    let (root, _) = load_root_policy_file(&root_path).map_err(|e| e.to_string())?;
    let opts = VerifyOptions {
        payload_dir: None,
        now_epoch,
        installed_version: None,
    };
    let result = audit_directory(&root, &root_path, &dir_path, &opts).map_err(|e| e.to_string())?;
    let report = AuditReport::new(
        "audit-dir",
        dir_path.to_string_lossy().to_string(),
        result.files_scanned,
        result.symlinks_skipped,
        result.findings,
        strict,
    );
    emit_report(&report, format)
}
