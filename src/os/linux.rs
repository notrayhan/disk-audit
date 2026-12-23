use crate::model::{finalize_label, CheckStatus, Finding, Label, OsInfo};
use crate::os::{unix_disk_space, unix_is_elevated, OsContext};
use crate::scan::{dir_stats, is_media_or_doc_ext};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_CLOUD_WALK_FILES: u64 = 50_000;

pub fn collect(scan_root: &Path) -> OsContext {
    let mut checks = Vec::new();
    let mut findings = Vec::new();

    let (os_name, os_version) = read_os_release();
    let is_wsl = detect_wsl();
    let elevated = unix_is_elevated();
    let (total_bytes, available_bytes) = unix_disk_space(scan_root).unzip();

    let (procs_ok, running_procs, proc_detail) = collect_running_processes();
    checks.push(CheckStatus {
        name: "running_processes".into(),
        ok: procs_ok,
        detail: proc_detail,
    });

    let (startup_check, mut startup_findings) = collect_autostart_entries();
    checks.push(startup_check);
    findings.append(&mut startup_findings);

    checks.push(collect_power_and_swap());

    let (cloud_check, mut cloud_findings) = collect_cloud_folders();
    checks.push(cloud_check);
    findings.append(&mut cloud_findings);

    let (dump_check, mut dump_findings) = collect_crash_dumps(procs_ok);
    checks.push(dump_check);
    findings.append(&mut dump_findings);

    let (cache_check, mut cache_findings) = collect_caches_and_temp(procs_ok, &running_procs);
    checks.push(cache_check);
    findings.append(&mut cache_findings);

    OsContext {
        os: OsInfo {
            family: "unix".into(),
            name: os_name,
            version: os_version,
            arch: env::consts::ARCH.into(),
            is_wsl,
            elevated,
        },
        total_bytes,
        available_bytes,
        checks,
        findings,
    }
}

fn read_os_release() -> (String, String) {
    let Ok(text) = fs::read_to_string("/etc/os-release") else {
        return ("Linux".into(), String::new());
    };
    let mut name = "Linux".to_string();
    let mut version = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("NAME=") {
            name = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version = v.trim_matches('"').to_string();
        }
    }
    (name, version)
}

fn detect_wsl() -> bool {
    fs::read_to_string("/proc/version")
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("microsoft") || lower.contains("wsl")
        })
        .unwrap_or(false)
}

fn collect_running_processes() -> (bool, HashSet<String>, String) {
    let mut procs = HashSet::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return (false, procs, "Could not read /proc.".into());
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            let trimmed = comm.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                procs.insert(trimmed);
            }
        }
    }
    let count = procs.len();
    (
        true,
        procs,
        format!("{count} unique running process names collected from /proc."),
    )
}

fn collect_autostart_entries() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut scanned = 0u64;
    let mut missing = 0u64;

    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        let dir = home.join(".config/autostart");
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                scanned += 1;
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                if let Some(exec_line) = text.lines().find_map(|l| l.strip_prefix("Exec=")) {
                    let bin = exec_line.split_whitespace().next().unwrap_or("");
                    if bin.starts_with('/') && !Path::new(bin).exists() {
                        missing += 1;
                        let mut evidence = BTreeMap::new();
                        evidence.insert("exec".into(), exec_line.into());
                        evidence.insert("target_exists".into(), false.into());
                        findings.push(Finding {
                            id: format!("linux.autostart_missing.{}", path.file_name().unwrap_or_default().to_string_lossy()),
                            category: "startup".into(),
                            path: path.display().to_string(),
                            size_bytes: 0,
                            label: Label::CheckFirst,
                            reasons: vec!["Autostart desktop entry references a missing binary.".into()],
                            evidence,
                            checks_used: vec!["startup_entries".into()],
                            suggested_action: "Inspect or remove the stale .desktop file if the app is no longer installed.".into(),
                        });
                    }
                }
            }
        }
    }

    (
        CheckStatus {
            name: "startup_entries".into(),
            ok: true,
            detail: format!(
                "{scanned} user autostart entry(ies) scanned, {missing} missing target(s)."
            ),
        },
        findings,
    )
}

fn collect_power_and_swap() -> CheckStatus {
    let power_states = fs::read_to_string("/sys/power/state")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let swaps_count = fs::read_to_string("/proc/swaps")
        .map(|s| s.lines().skip(1).count())
        .unwrap_or(0);
    let detail = if power_states.is_empty() {
        format!("{swaps_count} active swap entry(ies); /sys/power/state unavailable.")
    } else {
        format!("{swaps_count} active swap entry(ies); power states: {power_states}.")
    };
    CheckStatus {
        name: "power_and_swap".into(),
        ok: true,
        detail,
    }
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

    let mut found = 0u64;
    for name in [
        "Dropbox",
        "Nextcloud",
        "OneDrive",
        "Google Drive",
        "ownCloud",
    ] {
        let dir = home.join(name);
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
            id: format!(
                "linux.cloud_sync.{}",
                name.to_ascii_lowercase().replace(' ', "_")
            ),
            category: "cloud_sync".into(),
            path: dir.display().to_string(),
            size_bytes: size,
            label,
            reasons: vec![reason],
            evidence,
            checks_used: vec!["cloud_sync".into()],
            suggested_action:
                "Do not delete blindly. Verify cloud backup before removing any local sync folder."
                    .into(),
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

fn collect_crash_dumps(procs_ok: bool) -> (CheckStatus, Vec<Finding>) {
    let mut candidates = vec![
        ("linux.var_crash", PathBuf::from("/var/crash")),
        (
            "linux.systemd_coredump",
            PathBuf::from("/var/lib/systemd/coredump"),
        ),
    ];
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        candidates.push((
            "linux.user_coredump",
            home.join(".local/share/systemd/coredump"),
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
            vec!["Crash or core dump files. Only needed when debugging crashes.".into()];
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
            suggested_action: "Move old dumps to Trash or inspect recent ones before deleting."
                .into(),
        });
    }

    (
        CheckStatus {
            name: "crash_dumps".into(),
            ok: true,
            detail: format!("{found} non-empty crash dump location(s) found."),
        },
        findings,
    )
}

fn collect_caches_and_temp(
    procs_ok: bool,
    running_procs: &HashSet<String>,
) -> (CheckStatus, Vec<Finding>) {
    let mut targets: Vec<(&str, &str, PathBuf, &[&str], &str, &str)> = vec![(
        "linux.tmp",
        "temp",
        PathBuf::from("/tmp"),
        &[],
        "System temporary files directory.",
        "Avoid deleting active sockets or lock files; clear only old unused items if needed.",
    )];

    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        targets.push((
            "linux.user_cache",
            "cache",
            home.join(".cache"),
            &[],
            "XDG user cache directory. Apps regenerate cached data when needed.",
            "Move specific unused cache subfolders to Trash or clear via each tool's cleanup command.",
        ));
        targets.push((
            "linux.trash",
            "trash",
            home.join(".local/share/Trash"),
            &[],
            "Files already moved to Trash.",
            "Empty Trash only after confirming you do not need to restore any file inside it.",
        ));
        targets.push((
            "linux.cargo_registry_cache",
            "cache",
            home.join(".cargo/registry/cache"),
            &["cargo", "rustc"],
            "Downloaded Rust crate archives cached by Cargo.",
            "Close active Cargo builds before removing cached archives.",
        ));
        targets.push((
            "linux.npm_cacache",
            "cache",
            home.join(".npm/_cacache"),
            &["npm", "node"],
            "Downloaded npm package cache.",
            "Run 'npm cache clean --force' when no installs are running.",
        ));
        targets.push((
            "linux.pip_cache",
            "cache",
            home.join(".cache/pip"),
            &["pip", "pip3", "python", "python3"],
            "Downloaded Python wheel and package cache.",
            "Run 'pip cache purge' when no installs are running.",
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
        let proposed = if category == "temp" {
            Label::CheckFirst
        } else {
            Label::Safe
        };
        let label = finalize_label(
            proposed,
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
            detail: format!("{found} non-empty cache, trash, or temp location(s) found."),
        },
        findings,
    )
}
