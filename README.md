# disk-audit

`disk-audit` is a read-only, MIT-licensed Rust CLI that scans a drive, collects live OS state, and prints JSON findings with risk labels (`safe`, `check_first`, `keep`). An AI agent reads the JSON through the companion skill at [skills/disk-audit/SKILL.md](skills/disk-audit/SKILL.md) and explains what takes up space without guessing.

The binary contains no LLM code and needs no API keys.

## What v1 Checks

Every platform runs a shared parallel folder walk (no symlink following, hardlink deduplication on Unix, and bounded error samples) and fail-closed labeling. An item receives `safe` only when every relevant OS check succeeded and found no active process reference, redirected user folder, or local media inside a cloud sync folder. Unrecognized large folders always receive `check_first`.

- Windows: installed apps and missing uninstallers in the registry, running processes (`tasklist`) and startup entries, `HiberbootEnabled` and `hiberfil.sys`, cloud sync folders and redirected User Shell Folders (OneDrive, Dropbox, Google Drive, iCloudDrive), crash dumps (`LiveKernelReports`, `Minidump`, `MEMORY.DMP`, `CrashDumps`), Ubisoft launcher cache, AMD and NVIDIA shader caches, and Temp directories.
- Linux and WSL2: running processes from `/proc`, user `.desktop` autostart entries, swap and power state, cloud sync folders with local media detection, crash and core dumps, `~/.cache`, Trash, `/tmp`, and Cargo, npm, and pip caches.
- macOS: running processes from `ps`, `.app` bundles, LaunchAgents, `pmset` hibernate mode and `/var/vm/sleepimage`, cloud sync folders with local media detection, DiagnosticReports, `~/Library/Caches`, Xcode `DerivedData`, Homebrew cache, and Trash.

Raw NTFS MFT reading and Recycle Bin cleanup are deferred to v2.

## Usage

Build the binary with Rust:

```sh
cargo build --release
```

Run a read-only scan:

```sh
disk-audit scan [PATH] --top 20
```

Omit `PATH` to scan the default system drive on Windows or `HOME` on Linux and macOS. Pass `--top N` to adjust how many unrecognized large folders appear in `top_unknown_folders`.

## JSON Output

Each scan prints one JSON document with `schema_version`, `read_only: true`, `os`, `drive`, `checks`, `findings`, and `top_unknown_folders`. Every finding includes `id`, `category`, `path`, `size_bytes`, `label`, `reasons`, `evidence`, `checks_used`, and `suggested_action`.

## Agent Skill

Install or point your agent to [skills/disk-audit/SKILL.md](skills/disk-audit/SKILL.md). The skill runs `disk-audit scan`, explains failed OS checks first, groups findings by risk label, and keeps cleanup actions manual.

## License

MIT. See [LICENSE](LICENSE).
