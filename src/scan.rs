use crate::model::{FolderSummary, Label};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::UNIX_EPOCH;

const MAX_SAMPLE_ERRORS: usize = 10;
const MAX_THREADS: usize = 8;

#[derive(Debug, Default)]
pub struct DirStats {
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub errors: u64,
    pub sample_errors: Vec<String>,
    pub latest_modified_secs: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub scanned_bytes: u64,
    pub error_count: u64,
    pub sample_errors: Vec<String>,
    pub top_unknown_folders: Vec<FolderSummary>,
}

/// Returns true for common personal photos, videos, audio, and document extensions.
pub fn is_media_or_doc_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "heic"
            | "heif"
            | "webp"
            | "raw"
            | "cr2"
            | "nef"
            | "arw"
            | "dng"
            | "mp4"
            | "mov"
            | "mkv"
            | "avi"
            | "wmv"
            | "webm"
            | "wav"
            | "flac"
            | "mp3"
            | "m4a"
            | "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
    )
}

/// Walk a single path without following symlinks and collect size, counts, errors, and newest mtime.
pub fn dir_stats(root: &Path) -> DirStats {
    let mut seen_inodes = HashSet::new();
    walk_iterative(root, &mut seen_inodes)
}

fn should_skip_root_child(scan_root: &Path, child: &Path, is_wsl: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        if scan_root == Path::new("/") {
            if let Some(name) = child.file_name().and_then(|n| n.to_str()) {
                if matches!(name, "proc" | "sys" | "dev" | "run" | "snap") {
                    return true;
                }
                // shortcut: skip WSL Windows mounts when scanning `/`, upgrade with explicit `--include-mounts` if requested.
                if is_wsl && name == "mnt" {
                    return true;
                }
            }
        }
    }
    let _ = (scan_root, child, is_wsl);
    false
}

/// Parallel folder walk over immediate children of `scan_root`, returning totals and the top `top_n`
/// largest unrecognized folders labeled `check_first`.
pub fn scan_tree(
    scan_root: &Path,
    known_paths: &[PathBuf],
    top_n: usize,
    is_wsl: bool,
) -> ScanResult {
    let mut result = ScanResult::default();
    let entries = match fs::read_dir(scan_root) {
        Ok(rd) => rd,
        Err(err) => {
            result.error_count += 1;
            result
                .sample_errors
                .push(format!("{}: {}", scan_root.display(), err));
            return result;
        }
    };

    let mut child_dirs = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                push_error(
                    &mut result.sample_errors,
                    &mut result.error_count,
                    format!("{}: {}", scan_root.display(), err),
                );
                continue;
            }
        };
        let path = entry.path();
        if should_skip_root_child(scan_root, &path, is_wsl) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                push_error(
                    &mut result.sample_errors,
                    &mut result.error_count,
                    format!("{}: {}", path.display(), err),
                );
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            child_dirs.push(path);
        } else if ft.is_file() {
            result.scanned_files += 1;
            result.scanned_bytes += meta.len();
        }
    }

    let queue = Mutex::new(child_dirs);
    let collected: Mutex<Vec<(PathBuf, DirStats)>> = Mutex::new(Vec::new());

    let workers = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(MAX_THREADS)
        .max(1);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let next = queue.lock().ok().and_then(|mut q| q.pop());
                let Some(dir) = next else { break };
                // shortcut: deduplicates hardlinks within each top-level folder walk, not across separate top-level folders.
                let mut local_seen = HashSet::new();
                let stats = walk_iterative(&dir, &mut local_seen);

                if let Ok(mut out) = collected.lock() {
                    out.push((dir, stats));
                }
            });
        }
    });

    let normalized_known: Vec<String> = known_paths
        .iter()
        .map(|p| normalize_for_compare(p))
        .collect();

    let mut unknown = Vec::new();
    let collected = collected.into_inner().unwrap_or_default();
    for (dir, stats) in collected {
        result.scanned_files += stats.files;
        result.scanned_dirs += stats.dirs + 1;
        result.scanned_bytes += stats.bytes;
        result.error_count += stats.errors;
        for err in stats.sample_errors {
            if result.sample_errors.len() < MAX_SAMPLE_ERRORS {
                result.sample_errors.push(err);
            }
        }

        let dir_norm = normalize_for_compare(&dir);
        let is_known = normalized_known
            .iter()
            .any(|k| !k.is_empty() && (dir_norm == *k || dir_norm.starts_with(&format!("{k}/"))));

        if !is_known && stats.bytes > 0 {
            let mut reasons = vec![
                "Unrecognized folder with no OS rule confirming it is safe to remove.".to_string(),
            ];
            if stats.errors > 0 {
                reasons.push(format!(
                    "{} entries could not be read, so the reported size may be incomplete.",
                    stats.errors
                ));
            }
            unknown.push(FolderSummary {
                path: dir.display().to_string(),
                size_bytes: stats.bytes,
                file_count: stats.files,
                error_count: stats.errors,
                label: Label::CheckFirst,
                reasons,
            });
        }
    }

    unknown.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    unknown.truncate(top_n);
    result.top_unknown_folders = unknown;
    result
}

fn walk_iterative(root: &Path, seen_inodes: &mut HashSet<(u64, u64)>) -> DirStats {
    let mut stats = DirStats::default();
    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) => {
            push_error(
                &mut stats.sample_errors,
                &mut stats.errors,
                format!("{}: {}", root.display(), err),
            );
            return stats;
        }
    };

    if root_meta.file_type().is_symlink() {
        return stats;
    }
    if root_meta.file_type().is_file() {
        stats.files = 1;
        stats.bytes = root_meta.len();
        stats.latest_modified_secs = mtime_secs(&root_meta);
        return stats;
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                push_error(
                    &mut stats.sample_errors,
                    &mut stats.errors,
                    format!("{}: {}", dir.display(), err),
                );
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    push_error(
                        &mut stats.sample_errors,
                        &mut stats.errors,
                        format!("{}: {}", dir.display(), err),
                    );
                    continue;
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    push_error(
                        &mut stats.sample_errors,
                        &mut stats.errors,
                        format!("{}: {}", path.display(), err),
                    );
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stats.dirs += 1;
                stack.push(path);
            } else if ft.is_file() {
                if is_duplicate_hardlink(&meta, seen_inodes) {
                    continue;
                }
                stats.files += 1;
                stats.bytes += meta.len();
                if let Some(secs) = mtime_secs(&meta) {
                    stats.latest_modified_secs =
                        Some(stats.latest_modified_secs.map_or(secs, |cur| cur.max(secs)));
                }
            }
        }
    }
    stats
}

#[cfg(unix)]
fn is_duplicate_hardlink(meta: &fs::Metadata, seen_inodes: &mut HashSet<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    if meta.nlink() > 1 {
        return !seen_inodes.insert((meta.dev(), meta.ino()));
    }
    false
}

#[cfg(not(unix))]
fn is_duplicate_hardlink(_meta: &fs::Metadata, _seen_inodes: &mut HashSet<(u64, u64)>) -> bool {
    false
}

fn mtime_secs(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn push_error(samples: &mut Vec<String>, count: &mut u64, msg: String) {
    *count += 1;
    if samples.len() < MAX_SAMPLE_ERRORS {
        samples.push(msg);
    }
}

fn normalize_for_compare(path: &Path) -> String {
    let raw = path.display().to_string().replace('\\', "/");
    let trimmed = raw.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("disk-audit-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scans_unknown_folders_and_excludes_known_paths() {
        let root = temp_dir("scan");
        let known = root.join("cache");
        let unknown_big = root.join("big_dir");
        let unknown_small = root.join("small_dir");
        fs::create_dir_all(&known).unwrap();
        fs::create_dir_all(&unknown_big).unwrap();
        fs::create_dir_all(&unknown_small).unwrap();

        fs::write(known.join("a.bin"), vec![1u8; 500]).unwrap();
        fs::write(unknown_big.join("b.bin"), vec![2u8; 300]).unwrap();
        fs::write(unknown_small.join("c.bin"), vec![3u8; 50]).unwrap();

        let res = scan_tree(&root, &[known], 10, false);
        assert_eq!(res.scanned_files, 3);
        assert_eq!(res.scanned_bytes, 850);
        assert_eq!(res.top_unknown_folders.len(), 2);
        assert_eq!(res.top_unknown_folders[0].size_bytes, 300);
        assert_eq!(res.top_unknown_folders[0].label, Label::CheckFirst);
        assert_eq!(res.top_unknown_folders[1].size_bytes, 50);

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn detects_media_and_document_extensions() {
        assert!(is_media_or_doc_ext(Path::new("photo.JPG")));
        assert!(is_media_or_doc_ext(Path::new("clip.mp4")));
        assert!(is_media_or_doc_ext(Path::new("tax.pdf")));
        assert!(!is_media_or_doc_ext(Path::new("shader.cache")));
        assert!(!is_media_or_doc_ext(Path::new("noext")));
    }
}
