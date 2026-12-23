use crate::model::{finalize_label, CheckStatus, Finding, Label, OsInfo};
use crate::os::{unix_disk_space, unix_is_elevated, OsContext};
use crate::scan::{dir_stats, is_media_or_doc_ext};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_CLOUD_WALK_FILES: u64 = 50_000;

pub fn collect(scan_root: &Path) -> OsContext {
    let mut checks = Vec::new();
    let mut findings = Vec::new();

    let (os_name, os_version) = read_sw_vers();
    let elevated = unix_is_elevated();
    let (total_bytes, available_bytes) = unix_disk_space(scan_root).unzip();

    let (procs_ok, running_procs, proc_detail) = collect_running_processes();
    checks.push(CheckStatus {
        name: "running_processes".into(),
        ok: procs_ok,
        detail: proc_detail,
    });

    checks.push(collect_installed_apps());
    checks.push(collect_launch_agents());

    let (power_check, mut power_findings) = collect_sleep_image();
    checks.push(power_check);
    findings.append(&mut power_findings);

    let (cloud_check, mut cloud_findings) = collect_cloud_folders();
    checks.push(cloud_check);
    findings.append(&mut cloud_findings);

    let (dump_check, mut dump_findings) = collect_diagnostic_reports(procs_ok);
    checks.push(dump_check);
    findings.append(&mut dump_findings);

    let (cache_check, mut cache_findings) = collect_caches_and_trash(procs_ok, &running_procs);
    checks.push(cache_check);
    findings.append(&mut cache_findings);

    OsContext {
        os: OsInfo {
            family: "unix".into(),
            name: os_name,
            version: os_version,
            arch: env::consts::ARCH.into(),
            is_wsl: false,
            elevated,
        },
        total_bytes,
        available_bytes,
        checks,
        findings,
    }
}

fn read_sw_vers() -> (String, String) {
    let name = Command::new("sw_vers")
        .arg("-productName")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "macOS".into());
    let version = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    (name, version)
}

fn collect_running_processes() -> (bool, HashSet<String>, String) {
    let mut procs = HashSet::new();
    let out = match Command::new("ps").args(["-eo", "comm="]).output() {
        Ok(o) => o,
        Err(err) => return (false, procs, format!("ps failed: {err}")),
    };
    if !out.status.success() {
        return (false, procs, format!("ps exited with {}", out.status));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let base = Path::new(line.trim())
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(line.trim())
            .to_ascii_lowercase();
        if !base.is_empty() {
            procs.insert(base);
        }
    }
    let count = procs.len();
    (
        true,
        procs,
        format!("{count} unique running process names collected."),
    )
}

fn collect_installed_apps() -> CheckStatus {
    let mut count = 0u64;
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join("Applications"));
    }
    for dir in dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("app") {
                    count += 1;
                }
            }
        }
    }
    CheckStatus {
        name: "installed_apps".into(),
        ok: true,
        detail: format!("{count} .app bundle(s) found in /Applications and ~/Applications."),
    }
}

fn collect_launch_agents() -> CheckStatus {
    let mut count = 0u64;
    let mut dirs = vec![PathBuf::from("/Library/LaunchAgents")];
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join("Library/LaunchAgents"));
    }
    for dir in dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("plist") {
                    count += 1;
                }
            }
        }
    }
    CheckStatus {
        name: "startup_entries".into(),
        ok: true,
        detail: format!("{count} LaunchAgent plist(s) found."),
    }
}

fn collect_sleep_image() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let pmset_out = Command::new("pmset").arg("-g").output().ok();
    let (pmset_ok, hibernate_mode) = match pmset_out {
        Some(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let mode = text.lines().find_map(|line| {
                let mut parts = line.split_whitespace();
                let key = parts.next()?;
                let val = parts.next()?;
                if key == "hibernatemode" {
                    val.parse::<u32>().ok()
                } else {
                    None
                }
            });
            (true, mode)
        }
        _ => (false, None),
    };

    let sleepimage = PathBuf::from("/var/vm/sleepimage");
    if let Ok(meta) = fs::symlink_metadata(&sleepimage) {
        let mut evidence = BTreeMap::new();
        evidence.insert("sleepimage_bytes".into(), meta.len().into());
        match hibernate_mode {
            Some(m) => evidence.insert("hibernatemode".into(), m.into()),
            None => evidence.insert("hibernatemode".into(), serde_json::Value::Null),
        };
        let mut reasons = vec!["macOS sleep image managed by power management.".into()];
        let label = match hibernate_mode {
            Some(0) => {
                reasons.push("hibernatemode is 0; inspect whether sleepimage is leftover before changing it.".into());
                Label::CheckFirst
            }
            _ => {
                reasons.push(
                    "Safe-sleep or hibernation may rely on this file. Do not delete manually."
                        .into(),
                );
                Label::Keep
            }
        };
        findings.push(Finding {
            id: "macos.sleepimage".into(),
            category: "power".into(),
            path: sleepimage.display().to_string(),
            size_bytes: meta.len(),
            label,
            reasons,
            evidence,
            checks_used: vec!["power_hibernate".into()],
            suggested_action: "Manage sleep settings with 'pmset' instead of deleting /var/vm/sleepimage directly.".into(),
        });
    }

    let detail = match hibernate_mode {
        Some(m) => format!("hibernatemode={m}."),
        None if pmset_ok => "pmset succeeded, hibernatemode not reported.".into(),
        None => "pmset -g failed.".into(),
    };
    (
        CheckStatus {
            name: "power_hibernate".into(),
            ok: pmset_ok,
            detail,
        },
        findings,
    )
}

fn collect_cloud_folders() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return (
            CheckStatus {
                name: "cloud_sync".into(),
                ok: false,
                detail: "HOME is not set.".into(),
            },
            findings,
        );
    };

    let candidates = [
        ("icloud", home.join("Library/Mobile Documents")),
        ("cloud_storage", home.join("Library/CloudStorage")),
        ("dropbox", home.join("Dropbox")),
        ("onedrive", home.join("OneDrive")),
        ("google_drive", home.join("Google Drive")),
    ];

    let mut found = 0u64;
    for (slug, dir) in candidates {
        if !dir.is_dir() {
            continue;
        }
        found += 1;
        let (size, media_count, truncated) = count_local_media(&dir);
        let mut evidence = BTreeMap::new();
        evidence.insert("local_media_or_docs".into(), media_count.into());
        evidence.insert("walk_truncated".into(), truncated.into());
        let (label, reason) = if media_count > 0 {
            (
                Label::Keep,
                format!("Contains {media_count} local photo, video, audio, or document file(s) inside a cloud sync folder."),
            )
        } else {
            (
                Label::CheckFirst,
                "Cloud sync folder detected; confirm sync status before changing or deleting it."
                    .into(),
            )
        };
        findings.push(Finding {
            id: format!("macos.cloud_sync.{slug}"),
            category: "cloud_sync".into(),
            path: dir.display().to_string(),
            size_bytes: size,
            label,
            reasons: vec![reason],
            evidence,
            checks_used: vec!["cloud_sync".into()],
            suggested_action:
                "Do not delete blindly. Verify cloud backup before removing synced folders.".into(),
        });
    }

    (
        CheckStatus {
            name: "cloud_sync".into(),
            ok: true,
            detail: format!("{found} cloud sync folder(s) detected."),
        },
        findings,
    )
}

fn count_local_media(root: &Path) -> (u64, u64, bool) {
    let mut size = 0u64;
    let mut media = 0u64;
    let mut seen = 0u64;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if seen >= MAX_CLOUD_WALK_FILES {
                truncated = true;
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                seen += 1;
                size += meta.len();
                if is_media_or_doc_ext(&path) {
                    media += 1;
                }
            }
        }
        if truncated {
            break;
        }
    }
    (size, media, truncated)
}

fn collect_diagnostic_reports(procs_ok: bool) -> (CheckStatus, Vec<Finding>) {
    let mut candidates = vec![(
        "macos.system_diagnostic_reports",
        PathBuf::from("/Library/Logs/DiagnosticReports"),
    )];
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        candidates.push((
            "macos.user_diagnostic_reports",
            home.join("Library/Logs/DiagnosticReports"),
        ));
    }

    let mut found = 0u64;
    let mut findings = Vec::new();
    for (id, path) in candidates {
        if !path.exists() {
            continue;
        }
        let stats = dir_stats(&path);
        if stats.bytes == 0 {
            continue;
        }
        found += 1;
        let mut evidence = BTreeMap::new();
        evidence.insert("file_count".into(), stats.files.into());
        evidence.insert("error_count".into(), stats.errors.into());
        if let Some(ts) = stats.latest_modified_secs {
            evidence.insert("latest_modified_epoch_secs".into(), ts.into());
        }
        let mut reasons =
            vec!["Crash and diagnostic logs. Only needed when debugging app crashes.".into()];
        let label = finalize_label(
            Label::Safe,
            procs_ok && stats.errors == 0,
            false,
            false,
            &mut reasons,
        );
        findings.push(Finding {
            id: id.into(),
            category: "crash_dump".into(),
            path: path.display().to_string(),
            size_bytes: stats.bytes,
            label,
            reasons,
            evidence,
            checks_used: vec!["crash_dumps".into(), "running_processes".into()],
            suggested_action:
                "Move old reports to Trash after confirming you do not need them for debugging."
                    .into(),
        });
    }

    (
        CheckStatus {
            name: "crash_dumps".into(),
            ok: true,
            detail: format!("{found} non-empty diagnostic report location(s) found."),
        },
        findings,
    )
}

fn collect_caches_and_trash(
    procs_ok: bool,
    running_procs: &HashSet<String>,
) -> (CheckStatus, Vec<Finding>) {
    let mut targets: Vec<(&str, &str, PathBuf, &[&str], &str, &str)> = Vec::new();
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        targets.push((
            "macos.user_caches",
            "cache",
            home.join("Library/Caches"),
            &[],
            "User application caches. Apps regenerate them as needed.",
            "Close apps before clearing specific cache subfolders, or move them to Trash.",
        ));
        targets.push((
            "macos.xcode_derived_data",
            "cache",
            home.join("Library/Developer/Xcode/DerivedData"),
            &["xcode", "swift-frontend", "clang"],
            "Xcode build artifacts and index cache.",
            "Close Xcode before moving DerivedData to Trash.",
        ));
        targets.push((
            "macos.homebrew_cache",
            "cache",
            home.join("Library/Caches/Homebrew"),
            &["brew"],
            "Downloaded Homebrew bottles and source archives.",
            "Run 'brew cleanup' when no Homebrew installs are running.",
        ));
        targets.push((
            "macos.trash",
            "trash",
            home.join(".Trash"),
            &[],
            "Files already moved to Trash.",
            "Empty Trash only after confirming you do not need to restore any file inside it.",
        ));
    }

    let mut findings = Vec::new();
    let mut found = 0u64;
    for (id, category, path, proc_names, desc, action) in targets {
        if !path.exists() {
            continue;
        }
        let stats = dir_stats(&path);
        if stats.bytes == 0 {
            continue;
        }
        found += 1;
        let active_matches: Vec<&str> = proc_names
            .iter()
            .copied()
            .filter(|name| running_procs.contains(*name))
            .collect();
        let has_active_ref = !active_matches.is_empty();

        let mut evidence = BTreeMap::new();
        evidence.insert("file_count".into(), stats.files.into());
        evidence.insert("error_count".into(), stats.errors.into());
        evidence.insert("active_matching_processes".into(), active_matches.into());
        if let Some(ts) = stats.latest_modified_secs {
            evidence.insert("latest_modified_epoch_secs".into(), ts.into());
        }

        let mut reasons = vec![desc.to_string()];
        let label = finalize_label(
            Label::Safe,
            procs_ok && stats.errors == 0,
            has_active_ref,
            false,
            &mut reasons,
        );
        findings.push(Finding {
            id: id.into(),
            category: category.into(),
            path: path.display().to_string(),
            size_bytes: stats.bytes,
            label,
            reasons,
            evidence,
            checks_used: vec!["caches_and_temp".into(), "running_processes".into()],
            suggested_action: action.into(),
        });
    }

    (
        CheckStatus {
            name: "caches_and_temp".into(),
            ok: true,
            detail: format!("{found} non-empty cache or trash location(s) found."),
        },
        findings,
    )
}
