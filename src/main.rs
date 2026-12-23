mod model;
mod os;
mod scan;

use model::{AuditReport, DriveSummary};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

const DEFAULT_TOP: usize = 20;

#[derive(Debug, PartialEq, Eq)]
struct CliArgs {
    path: PathBuf,
    top: usize,
}

fn default_scan_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(drive) = env::var("SystemDrive") {
            return PathBuf::from(format!("{drive}\\"));
        }
        PathBuf::from("C:\\")
    }
    #[cfg(not(windows))]
    {
        env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"))
    }
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<CliArgs>, String> {
    let mut iter = args.into_iter();
    let _bin = iter.next();
    let Some(first) = iter.next() else {
        return Ok(Some(CliArgs {
            path: default_scan_root(),
            top: DEFAULT_TOP,
        }));
    };

    match first.as_str() {
        "-h" | "--help" => {
            print_help();
            return Ok(None);
        }
        "-V" | "--version" => {
            println!("disk-audit {}", env!("CARGO_PKG_VERSION"));
            return Ok(None);
        }
        "scan" => {}
        other => {
            return Err(format!(
                "Unknown command '{other}'. Run 'disk-audit --help'."
            ));
        }
    }

    let mut path: Option<PathBuf> = None;
    let mut top = DEFAULT_TOP;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--top" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing number after --top.".to_string())?;
                top = val.parse::<usize>().map_err(|_| {
                    format!("Invalid --top value '{val}'. Expected a non-negative integer.")
                })?;
            }
            "--json" => {
                // JSON is already the default and only output format in v1.
            }
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown flag '{flag}'. Run 'disk-audit --help'."));
            }
            raw_path => {
                if path.is_some() {
                    return Err(format!("Unexpected extra argument '{raw_path}'."));
                }
                path = Some(PathBuf::from(raw_path));
            }
        }
    }

    Ok(Some(CliArgs {
        path: path.unwrap_or_else(default_scan_root),
        top,
    }))
}

fn print_help() {
    println!(
        "disk-audit {} - read-only cross-platform disk auditor (JSON output)

USAGE:
  disk-audit scan [PATH] [--top N]

OPTIONS:
  --top N     Number of largest unrecognized folders to include (default: {})
  --json      Emit JSON (default)
  -h, --help  Print this help text
  -V, --version  Print version",
        env!("CARGO_PKG_VERSION"),
        DEFAULT_TOP
    );
}

fn main() {
    let args = match parse_args(env::args()) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return,
        Err(msg) => {
            eprintln!("error: {msg}");
            process::exit(2);
        }
    };

    if !args.path.exists() {
        eprintln!("error: scan path does not exist: {}", args.path.display());
        process::exit(2);
    }

    let start = Instant::now();
    let ctx = os::collect(&args.path);
    let known_paths: Vec<PathBuf> = ctx
        .findings
        .iter()
        .map(|f| Path::new(&f.path).to_path_buf())
        .collect();

    let scan_res = scan::scan_tree(&args.path, &known_paths, args.top, ctx.os.is_wsl);

    let mut findings = ctx.findings;
    findings.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
    });

    let report = AuditReport {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scan_root: args.path.display().to_string(),
        read_only: true,
        elapsed_ms: start.elapsed().as_millis() as u64,
        os: ctx.os,
        drive: DriveSummary {
            total_bytes: ctx.total_bytes,
            available_bytes: ctx.available_bytes,
            scanned_files: scan_res.scanned_files,
            scanned_dirs: scan_res.scanned_dirs,
            scanned_bytes: scan_res.scanned_bytes,
            error_count: scan_res.error_count,
            sample_errors: scan_res.sample_errors,
        },
        checks: ctx.checks,
        findings,
        top_unknown_folders: scan_res.top_unknown_folders,
    };

    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("error: failed to serialize report: {err}");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_path_and_top() {
        let parsed = parse_args(["disk-audit", "scan", "/tmp", "--top", "5"].map(String::from))
            .unwrap()
            .unwrap();
        assert_eq!(parsed.path, PathBuf::from("/tmp"));
        assert_eq!(parsed.top, 5);
    }

    #[test]
    fn rejects_invalid_top() {
        let err = parse_args(["disk-audit", "scan", "--top", "abc"].map(String::from)).unwrap_err();
        assert!(err.contains("Invalid --top value"));
    }

    #[test]
    fn rejects_unknown_command() {
        let err = parse_args(["disk-audit", "delete"].map(String::from)).unwrap_err();
        assert!(err.contains("Unknown command"));
    }
}
