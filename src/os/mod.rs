use crate::model::{CheckStatus, Finding, OsInfo};
use std::path::Path;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

pub struct OsContext {
    pub os: OsInfo,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub checks: Vec<CheckStatus>,
    pub findings: Vec<Finding>,
}

pub fn collect(scan_root: &Path) -> OsContext {
    #[cfg(target_os = "windows")]
    {
        windows::collect(scan_root)
    }
    #[cfg(target_os = "linux")]
    {
        linux::collect(scan_root)
    }
    #[cfg(target_os = "macos")]
    {
        macos::collect(scan_root)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = scan_root;
        OsContext {
            os: OsInfo {
                family: std::env::consts::FAMILY.to_string(),
                name: std::env::consts::OS.to_string(),
                version: String::new(),
                arch: std::env::consts::ARCH.to_string(),
                is_wsl: false,
                elevated: false,
            },
            total_bytes: None,
            available_bytes: None,
            checks: vec![CheckStatus {
                name: "os_collectors".to_string(),
                ok: false,
                detail: "No OS collectors exist for this platform; all unknown folders fail closed to check_first.".to_string(),
            }],
            findings: Vec::new(),
        }
    }
}

/// Parse `df -Pk <path>` output into `(total_bytes, available_bytes)`.
#[allow(dead_code)]
pub fn parse_df_pk(output: &str) -> Option<(u64, u64)> {
    let line = output.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kb: u64 = cols[1].parse().ok()?;
    let avail_kb: u64 = cols[3].parse().ok()?;
    Some((total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024)))
}

#[cfg(unix)]
pub fn unix_disk_space(path: &Path) -> Option<(u64, u64)> {
    let out = std::process::Command::new("df")
        .arg("-Pk")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df_pk(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(unix)]
pub fn unix_is_elevated() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_posix_df_output() {
        let sample = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sdd 1000 400 600 40% /\n";
        assert_eq!(parse_df_pk(sample), Some((1000 * 1024, 600 * 1024)));
        assert_eq!(parse_df_pk("bad"), None);
    }
}
