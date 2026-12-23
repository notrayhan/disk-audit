use crate::model::{finalize_label, CheckStatus, Finding, Label, OsInfo};
use crate::os::OsContext;
use crate::scan::{dir_stats, is_media_or_doc_ext};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use winreg::RegKey;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const MAX_CLOUD_WALK_FILES: u64 = 50_000;

#[link(name = "kernel32")]
extern "system" {
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
}

pub fn collect(scan_root: &Path) -> OsContext {
    let mut checks = Vec::new();
    let mut findings = Vec::new();

    let (os_name, os_version) = read_os_version();
    let elevated = is_elevated();
    let (total_bytes, available_bytes) = disk_space(scan_root).unzip();

    // 2. Running processes and startup entries (collected early so later checks can fail closed).
    let (procs_ok, running_procs, proc_detail) = collect_running_processes();
    checks.push(CheckStatus {
        name: "running_processes".into(),
        ok: procs_ok,
        detail: proc_detail,
    });

    let (startup_check, mut startup_findings) = collect_startup_entries();
    checks.push(startup_check);
    findings.append(&mut startup_findings);

    // 1. Installed apps and uninstall registry entries (including missing uninstallers).
    let (apps_check, mut app_findings) = collect_uninstall_entries();
    checks.push(apps_check);
    findings.append(&mut app_findings);

    // 3. Sleep/hibernate flags and hiberfil.sys.
    let (power_check, mut power_findings) = collect_power_hibernate(scan_root);
    checks.push(power_check);
    findings.append(&mut power_findings);

    // 4. Cloud sync links, local-only media, and redirected User Shell Folders.
    let (cloud_check, mut cloud_findings) = collect_cloud_and_shell_folders();
    checks.push(cloud_check);
    findings.append(&mut cloud_findings);

    // 5. Crash dumps (LiveKernelReports, WATCHDOG, Minidump, MEMORY.DMP, CrashDumps).
    let (dump_check, mut dump_findings) = collect_crash_dumps(procs_ok);
    checks.push(dump_check);
    findings.append(&mut dump_findings);

    // 6. Game launcher patch caches, GPU shader caches, and Temp.
    let (cache_check, mut cache_findings) = collect_caches_and_temp(procs_ok, &running_procs);
    checks.push(cache_check);
    findings.append(&mut cache_findings);

    OsContext {
        os: OsInfo {
            family: "windows".into(),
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

fn read_os_version() -> (String, String) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ | KEY_WOW64_64KEY,
    ) else {
        return ("Windows".into(), String::new());
    };
    let name: String = key
        .get_value("ProductName")
        .unwrap_or_else(|_| "Windows".into());
    let display: String = key.get_value("DisplayVersion").unwrap_or_default();
    let build: String = key.get_value("CurrentBuild").unwrap_or_default();
    let ubr: u32 = key.get_value("UBR").unwrap_or(0);
    let version = if !build.is_empty() && ubr > 0 {
        format!("{display} build {build}.{ubr}").trim().to_string()
    } else if !build.is_empty() {
        format!("{display} build {build}").trim().to_string()
    } else {
        display
    };
    (name, version)
}

fn is_elevated() -> bool {
    Command::new("fltmc")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn disk_space(path: &Path) -> Option<(u64, u64)> {
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    // SAFETY: `wide` is null-terminated and output pointers reference valid stack variables.
    let ok =
        unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total, &mut total_free) };
    if ok != 0 {
        Some((total, free_avail))
    } else {
        None
    }
}

fn collect_running_processes() -> (bool, HashSet<String>, String) {
    let mut procs = HashSet::new();
    let out = match Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
    {
        Ok(o) => o,
        Err(err) => return (false, procs, format!("tasklist failed: {err}")),
    };
    if !out.status.success() {
        return (false, procs, format!("tasklist exited with {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                procs.insert(rest[..end].to_ascii_lowercase());
            }
        }
    }
    let count = procs.len();
    (
        true,
        procs,
        format!("{count} unique running image names collected."),
    )
}

fn collect_startup_entries() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut scanned = 0u64;
    let mut ok_any = false;
    let mut missing = 0u64;

    let run_keys = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ,
            "HKCU\\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ | KEY_WOW64_64KEY,
            "HKLM\\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ | KEY_WOW64_32KEY,
            "HKLM32\\Run",
        ),
    ];

    for (hive, subkey, flags, label) in run_keys {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(subkey, flags) else {
            continue;
        };
        ok_any = true;
        for item in key.enum_values().flatten() {
            let (name, _val) = item;
            let raw: String = match key.get_value(&name) {
                Ok(v) => v,
                Err(_) => continue,
            };
            scanned += 1;
            let expanded = expand_env(&raw);
            if let Some(exe) = extract_executable_path(&expanded) {
                if !is_builtin_launcher(&exe) && !Path::new(&exe).exists() {
                    missing += 1;
                    let mut evidence = BTreeMap::new();
                    evidence.insert("startup_source".into(), label.into());
                    evidence.insert("entry_name".into(), name.clone().into());
                    evidence.insert("target_command".into(), raw.into());
                    evidence.insert("target_exists".into(), false.into());
                    findings.push(Finding {
                        id: format!("windows.startup_missing.{}", slug(&name)),
                        category: "startup".into(),
                        path: format!("{label}\\{name}"),
                        size_bytes: 0,
                        label: Label::CheckFirst,
                        reasons: vec![
                            "Startup entry points to an executable that does not exist.".into()
                        ],
                        evidence,
                        checks_used: vec!["startup_entries".into()],
                        suggested_action:
                            "Disable or inspect the startup entry in Task Manager or the registry."
                                .into(),
                    });
                }
            }
        }
    }

    for env_key in ["APPDATA", "PROGRAMDATA"] {
        if let Ok(base) = env::var(env_key) {
            let dir = PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(rd) = fs::read_dir(&dir) {
                ok_any = true;
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    scanned += 1;
                }
            }
        }
    }

    (
        CheckStatus {
            name: "startup_entries".into(),
            ok: ok_any,
            detail: format!("{scanned} startup entries scanned, {missing} missing target(s)."),
        },
        findings,
    )
}

fn collect_uninstall_entries() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut total_apps = 0u64;
    let mut missing_uninstaller = 0u64;
    let mut ok_any = false;

    let hives = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WOW64_64KEY,
            "HKLM64",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WOW64_32KEY,
            "HKLM32",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ,
            "HKCU",
        ),
    ];

    for (hive, subkey, flags, source) in hives {
        let root = RegKey::predef(hive);
        let Ok(uninstall_key) = root.open_subkey_with_flags(subkey, flags) else {
            continue;
        };
        ok_any = true;

        for app_key_name in uninstall_key.enum_keys().flatten() {
            let Ok(app_key) = uninstall_key.open_subkey_with_flags(&app_key_name, KEY_READ) else {
                continue;
            };
            let display_name: String = app_key.get_value("DisplayName").unwrap_or_default();
            if display_name.trim().is_empty() {
                continue;
            }
            total_apps += 1;

            let uninstall_str: String = app_key
                .get_value("UninstallString")
                .or_else(|_| app_key.get_value("QuietUninstallString"))
                .unwrap_or_default();
            if uninstall_str.trim().is_empty() {
                continue;
            }
            let expanded = expand_env(&uninstall_str);
            let Some(exe) = extract_executable_path(&expanded) else {
                continue;
            };
            if is_builtin_launcher(&exe) || Path::new(&exe).exists() {
                continue;
            }

            missing_uninstaller += 1;
            let estimated_kb: u32 = app_key.get_value("EstimatedSize").unwrap_or(0);
            let install_location: String = app_key.get_value("InstallLocation").unwrap_or_default();
            let mut evidence = BTreeMap::new();
            evidence.insert("registry_source".into(), source.into());
            evidence.insert("display_name".into(), display_name.clone().into());
            evidence.insert("uninstall_string".into(), uninstall_str.into());
            evidence.insert("uninstaller_exists".into(), false.into());
            if !install_location.is_empty() {
                evidence.insert("install_location".into(), install_location.into());
            }

            findings.push(Finding {
                id: format!("windows.missing_uninstaller.{}", slug(&display_name)),
                category: "installed_app".into(),
                path: format!("{source}\\Uninstall\\{app_key_name}"),
                size_bytes: u64::from(estimated_kb).saturating_mul(1024),
                label: Label::CheckFirst,
                reasons: vec![format!(
                    "Uninstall entry for '{display_name}' points to a missing executable."
                )],
                evidence,
                checks_used: vec!["installed_apps".into()],
                suggested_action: "Confirm whether the app files still exist before repairing or removing the stale registry entry.".into(),
            });
        }
    }

    (
        CheckStatus {
            name: "installed_apps".into(),
            ok: ok_any,
            detail: format!("{total_apps} uninstall entries scanned, {missing_uninstaller} with missing uninstaller."),
        },
        findings,
    )
}

fn collect_power_hibernate(scan_root: &Path) -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hiberboot: Option<u32> = hklm
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|k| k.get_value("HiberbootEnabled").ok());

    let reg_ok = hiberboot.is_some();
    let sys_drive = env::var("SystemDrive")
        .map(|d| PathBuf::from(format!("{d}\\")))
        .unwrap_or_else(|_| scan_root.to_path_buf());
    let hiberfil = sys_drive.join("hiberfil.sys");

    if let Ok(meta) = fs::symlink_metadata(&hiberfil) {
        let size = meta.len();
        let mut evidence = BTreeMap::new();
        evidence.insert("hiberfil_exists".into(), true.into());
        evidence.insert("hiberfil_bytes".into(), size.into());
        match hiberboot {
            Some(v) => evidence.insert("hiberboot_enabled".into(), v.into()),
            None => evidence.insert("hiberboot_enabled".into(), serde_json::Value::Null),
        };

        let mut reasons = Vec::new();
        let proposed = if hiberboot == Some(0) {
            reasons.push(
                "hiberfil.sys is present and Fast Startup (HiberbootEnabled) is already 0.".into(),
            );
            reasons.push(
                "Disabling hibernation frees this file, though it removes Windows Hibernate."
                    .into(),
            );
            Label::Safe
        } else if hiberboot == Some(1) {
            reasons
                .push("Fast Startup (HiberbootEnabled=1) is active and uses hiberfil.sys.".into());
            Label::CheckFirst
        } else {
            reasons.push("Could not read HiberbootEnabled from the registry.".into());
            Label::Safe
        };

        let label = finalize_label(proposed, reg_ok, false, false, &mut reasons);
        findings.push(Finding {
            id: "windows.hiberfil".into(),
            category: "power".into(),
            path: hiberfil.display().to_string(),
            size_bytes: size,
            label,
            reasons,
            evidence,
            checks_used: vec!["power_hibernate".into()],
            suggested_action: "Run 'powercfg /h off' from an elevated terminal if you do not use Hibernate or Fast Startup.".into(),
        });
    }

    let detail = match hiberboot {
        Some(v) => format!("HiberbootEnabled={v}."),
        None => "Failed to read HiberbootEnabled registry value.".into(),
    };
    (
        CheckStatus {
            name: "power_hibernate".into(),
            ok: reg_ok,
            detail,
        },
        findings,
    )
}

fn collect_cloud_and_shell_folders() -> (CheckStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut redirected = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let shell_ok = if let Ok(key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        KEY_READ,
    ) {
        for name in [
            "Desktop",
            "Personal",
            "My Pictures",
            "My Videos",
            "My Music",
            "{374DE290-123F-4565-9164-39C4925E467B}",
        ] {
            if let Ok(val) = key.get_value::<String, _>(name) {
                let lower = val.to_ascii_lowercase();
                if lower.contains("onedrive")
                    || lower.contains("dropbox")
                    || lower.contains("google drive")
                    || lower.contains("icloud")
                {
                    redirected.push(format!("{name} -> {val}"));
                }
            }
        }
        true
    } else {
        false
    };

    let mut cloud_dirs = Vec::new();
    if let Ok(profile) = env::var("USERPROFILE") {
        let profile_path = PathBuf::from(&profile);
        if let Ok(rd) = fs::read_dir(&profile_path) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if lower == "onedrive"
                    || lower.starts_with("onedrive -")
                    || lower == "dropbox"
                    || lower == "google drive"
                    || lower == "iclouddrive"
                {
                    cloud_dirs.push(entry.path());
                }
            }
        }
    }

    for dir in cloud_dirs {
        let (size, local_media, cloud_placeholders, is_reparse, truncated) =
            inspect_cloud_dir(&dir);
        let dir_str = dir.display().to_string();
        let dir_lower = dir_str.to_ascii_lowercase();
        let is_redirect_target = redirected
            .iter()
            .any(|r| r.to_ascii_lowercase().contains(&dir_lower));

        let mut evidence = BTreeMap::new();
        evidence.insert("local_media_or_docs".into(), local_media.into());
        evidence.insert("cloud_placeholder_files".into(), cloud_placeholders.into());
        evidence.insert("is_reparse_point".into(), is_reparse.into());
        evidence.insert("redirected_shell_folder".into(), is_redirect_target.into());
        evidence.insert("walk_truncated".into(), truncated.into());

        let mut reasons = Vec::new();
        let label = if local_media > 0 || is_redirect_target {
            if local_media > 0 {
                reasons.push(format!(
                    "Contains {local_media} local photo, video, audio, or document file(s) inside a cloud sync folder."
                ));
            }
            if is_redirect_target {
                reasons
                    .push("One or more Windows User Shell Folders point into this folder.".into());
            }
            Label::Keep
        } else {
            reasons.push(
                "Cloud sync folder detected; confirm sync status before changing or deleting it."
                    .into(),
            );
            Label::CheckFirst
        };
        if is_reparse {
            reasons.push(
                "Folder root has the Windows reparse point attribute (link or cloud placeholder)."
                    .into(),
            );
        }

        findings.push(Finding {
            id: format!("windows.cloud_sync.{}", slug(&dir_str)),
            category: "cloud_sync".into(),
            path: dir_str,
            size_bytes: size,
            label,
            reasons,
            evidence,
            checks_used: vec!["cloud_sync_and_shell_folders".into()],
            suggested_action: "Do not delete blindly. Copy local-only media elsewhere or verify cloud backup first.".into(),
        });
    }

    (
        CheckStatus {
            name: "cloud_sync_and_shell_folders".into(),
            ok: shell_ok,
            detail: format!(
                "{} redirected User Shell Folder(s) detected.",
                redirected.len()
            ),
        },
        findings,
    )
}

fn inspect_cloud_dir(root: &Path) -> (u64, u64, u64, bool, bool) {
    let root_reparse = fs::symlink_metadata(root)
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(false);
    let mut size = 0u64;
    let mut local_media = 0u64;
    let mut placeholders = 0u64;
    let mut seen_files = 0u64;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if seen_files >= MAX_CLOUD_WALK_FILES {
                truncated = true;
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let attrs = meta.file_attributes();
            let is_placeholder = (attrs
                & (FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
                != 0;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                seen_files += 1;
                if is_placeholder {
                    placeholders += 1;
                } else {
                    size += meta.len();
                    if is_media_or_doc_ext(&path) {
                        local_media += 1;
                    }
                }
            }
        }
        if truncated {
            break;
        }
    }
    (size, local_media, placeholders, root_reparse, truncated)
}

fn collect_crash_dumps(procs_ok: bool) -> (CheckStatus, Vec<Finding>) {
    let mut candidates = Vec::new();
    if let Ok(windir) = env::var("WINDIR") {
        let w = PathBuf::from(windir);
        candidates.push(("windows.live_kernel_reports", w.join("LiveKernelReports")));
        candidates.push(("windows.minidump", w.join("Minidump")));
        candidates.push(("windows.memory_dmp", w.join("MEMORY.DMP")));
    }
    if let Ok(local) = env::var("LOCALAPPDATA") {
        candidates.push((
            "windows.user_crashdumps",
            PathBuf::from(local).join("CrashDumps"),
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

        let mut reasons = vec![
            "Windows crash or kernel dump files. They are only needed when debugging crashes."
                .into(),
        ];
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
            suggested_action: "Move old dumps to the Recycle Bin after confirming you do not need them to debug recent crashes.".into(),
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
    let local = env::var("LOCALAPPDATA").ok().map(PathBuf::from);
    let pf86 = env::var("ProgramFiles(x86)").ok().map(PathBuf::from);
    let windir = env::var("WINDIR").ok().map(PathBuf::from);
    let temp = env::var("TEMP").ok().map(PathBuf::from);

    let mut targets: Vec<(&str, &str, PathBuf, &[&str], &str)> = Vec::new();
    if let Some(p) = &pf86 {
        targets.push((
            "windows.ubisoft_patch_cache",
            "cache",
            p.join(r"Ubisoft\Ubisoft Game Launcher\cache"),
            &["upc.exe", "ubisoftconnect.exe", "ubisoftgamelauncher.exe"],
            "Ubisoft launcher cache or downloaded patch files.",
        ));
    }
    if let Some(l) = &local {
        targets.push((
            "windows.ubisoft_local_cache",
            "cache",
            l.join(r"Ubisoft Game Launcher\cache"),
            &["upc.exe", "ubisoftconnect.exe", "ubisoftgamelauncher.exe"],
            "Ubisoft launcher user cache.",
        ));
        for (id, rel) in [
            ("windows.amd_dxccache", r"AMD\DxcCache"),
            ("windows.amd_dxcache", r"AMD\DxCache"),
            ("windows.amd_glcache", r"AMD\GLCache"),
            ("windows.amd_vkcache", r"AMD\VkCache"),
            ("windows.nvidia_dxcache", r"NVIDIA\DXCache"),
            ("windows.nvidia_glcache", r"NVIDIA\GLCache"),
            ("windows.d3dscache", "D3DSCache"),
        ] {
            targets.push((
                id,
                "cache",
                l.join(rel),
                &[],
                "GPU shader cache. Deleting it is safe but games may stutter briefly while shaders rebuild.",
            ));
        }
        targets.push((
            "windows.local_temp",
            "temp",
            l.join("Temp"),
            &[],
            "Per-user temporary files. Active installers or apps may hold locks on recent files.",
        ));
    }
    if let Some(t) = temp {
        let already = local
            .as_ref()
            .map(|l| {
                l.join("Temp")
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&t.to_string_lossy())
            })
            .unwrap_or(false);
        if !already {
            targets.push((
                "windows.env_temp",
                "temp",
                t,
                &[],
                "Temporary files directory referenced by %TEMP%.",
            ));
        }
    }
    if let Some(w) = &windir {
        targets.push((
            "windows.system_temp",
            "temp",
            w.join("Temp"),
            &[],
            "System temporary files directory.",
        ));
    }

    let mut findings = Vec::new();
    let mut found = 0u64;
    for (id, category, path, proc_names, desc) in targets {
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
        let proposed = if category == "temp" && stats.errors > 0 {
            reasons.push("Some files could not be read or may be locked by running apps.".into());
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
            suggested_action: "Close related apps if open, then move files to the Recycle Bin or use built-in cache cleanup.".into(),
        });
    }

    (
        CheckStatus {
            name: "caches_and_temp".into(),
            ok: true,
            detail: format!("{found} non-empty cache or temp location(s) found."),
        },
        findings,
    )
}

fn expand_env(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let mut var = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '%' {
                    closed = true;
                    break;
                }
                var.push(next);
            }
            if closed && !var.is_empty() {
                if let Ok(val) = env::var(&var) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(&var);
                    out.push('%');
                }
            } else {
                out.push('%');
                out.push_str(&var);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_executable_path(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        return Some(trimmed[..idx + 4].trim().to_string());
    }
    trimmed.split_whitespace().next().map(|s| s.to_string())
}

fn is_builtin_launcher(exe: &str) -> bool {
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "msiexec.exe"
            | "msiexec"
            | "rundll32.exe"
            | "rundll32"
            | "cmd.exe"
            | "cmd"
            | "powershell.exe"
    )
}

fn slug(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_quoted_and_unquoted_exe_paths() {
        assert_eq!(
            extract_executable_path(r#""C:\Program Files\App\unins000.exe" /SILENT"#),
            Some(r"C:\Program Files\App\unins000.exe".into())
        );
        assert_eq!(
            extract_executable_path(r"C:\Games\Launcher\uninstall.exe --quiet"),
            Some(r"C:\Games\Launcher\uninstall.exe".into())
        );
    }

    #[test]
    fn recognizes_builtin_launchers() {
        assert!(is_builtin_launcher(r"C:\Windows\System32\msiexec.exe"));
        assert!(!is_builtin_launcher(r"C:\Program Files\App\uninst.exe"));
    }
}
