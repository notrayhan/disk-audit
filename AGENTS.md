# AGENTS.md — disk-audit

## Overview
`disk-audit` is a read-only, MIT-licensed cross-platform **Rust CLI + companion agent skill** (`skills/disk-audit/SKILL.md`) that scans a drive, collects live OS context, and prints compact JSON findings with fail-closed risk labels (`safe`, `check_first`, `keep`) and evidence.

Why it exists: Disk scanners like WizTree/WinDirStat/`ncdu` show folder sizes, not live OS safety context. When AI agents try to free space ad-hoc, they burn tokens and can miss running processes, Fast Startup flags, broken uninstallers, or local-only photos inside cloud sync folders. `disk-audit` emits verified OS facts as plain JSON with **no LLM code and no API keys** inside the binary; the host coding agent explains the report.

Chosen language: **Rust** — one fast, dependency-free executable across Windows, macOS, and Linux that can later back a Tauri desktop UI.

## Current Snapshot
- **Branch**: `main` at `eccb634` (`Initial v1 read-only disk-audit CLI, OS collectors, skill, and CI`), clean working tree, pushed to `https://github.com/notrayhan/disk-audit`.
- **CI status**: Green across `ubuntu-latest`, `windows-latest`, and `macos-latest` (`cargo test` and `cargo build --release`).
- **Verification gap**: CI proves compilation and unit tests on all 3 OSes, **not** live runtime behavior against real Windows registry keys / OneDrive placeholders, macOS permissions, or Linux systems.
- **WSL2 local build note**: `rustc` and `cargo` are installed in `~/.cargo/bin`, and crate dependencies are fetched, but compiling locally in WSL2 requires a C linker (`sudo apt update && sudo apt install -y build-essential`).

## Architecture & Key Files
- `Cargo.toml` — Minimal dependencies: `serde`, `serde_json`, and `winreg` (`cfg(windows)`).
- `src/main.rs` — CLI parser (`disk-audit scan [PATH] --top 20`, `--version`).
- `src/model.rs` — Compact JSON output schema (`schema_version`, `read_only: true`, `os`, `drive`, `checks`, `findings`, `top_unknown_folders`) and fail-closed `finalize_label`.
- `src/scan.rs` — Parallel symlink-safe folder walk, Unix hardlink deduplication per top-level folder, and bounded error samples.
- `src/os/mod.rs` — Platform module dispatch via `#[cfg(target_os = ...)]`.
- `src/os/windows.rs` — Six high-signal checks (from a real Windows cleanup that freed 40.3 GB safely):
  1. Installed apps & uninstall registry entries (including missing uninstallers) via `winreg`.
  2. Running processes (`tasklist`) and startup entries.
  3. Sleep/hibernate flags & files (`HiberbootEnabled`, `hiberfil.sys`).
  4. Cloud sync folders, local-only media inside sync folders, and redirected User Shell Folders (OneDrive, Dropbox, Google Drive, iCloudDrive).
  5. Crash dumps (`LiveKernelReports`, `Minidump`, `MEMORY.DMP`, `CrashDumps`).
  6. Game launcher patch caches (Ubisoft) + GPU shader caches (AMD/NVIDIA) + Temp directories.
- `src/os/linux.rs` — `/proc` processes, `.desktop` autostart, swap/power state, cloud sync folders, crash/core dumps, `~/.cache`, Trash, `/tmp`, Cargo/npm/pip caches.
- `src/os/macos.rs` — `ps` processes, `.app` bundles, LaunchAgents, `pmset` hibernate mode & `/var/vm/sleepimage`, cloud sync folders, DiagnosticReports, `~/Library/Caches`, Xcode `DerivedData`, Homebrew cache, Trash.
- `skills/disk-audit/SKILL.md` — Standard skill folder instructing host agents to run `disk-audit scan`, report failed `checks` first, sort findings by `size_bytes` descending grouped by risk label, and keep cleanup manual.
- `.github/workflows/ci.yml` — 3-OS test and release-build workflow.

## Settled Design Rules
- **Strictly read-only in v1**: Never delete files, touch registry keys, or run destructive cleanup commands inside the v1 CLI or skill.
- **Fail-closed risk labeling**: An item receives `safe` **only** when every relevant OS check succeeded (`ok: true`) and found no running process reference, startup entry, redirected user folder, or local-only media inside a cloud sync folder. Unrecognized large folders always receive `check_first`.
- **Compact JSON by default**: Never dump a full directory tree; emit summary, curated findings with `evidence` and `checks_used`, and top `N` unknown folders (`--top 20` default) so AI context stays small.
- **Lean dependencies**: Prefer direct reads (`/proc`, `winreg`, standard folders) and read-only built-in OS commands (`tasklist`, `powercfg`, `ps`, `pmset`) over heavy cross-platform crates.
- **Safety model for future cleanup (v2)**: Recycle Bin / Trash by default (never permanent delete by default), official OS commands (`powercfg`, `DISM`, `pnputil`, `brew cleanup`) for system items, and a JSON audit log of every action.

## Commands & Verification
```bash
cargo test                              # unit tests
cargo build --release                   # build optimized binary
cargo run -- scan [PATH] --top 20       # run read-only scan locally
```
Test natively on Windows (`C:\`) and macOS (MacBook) to validate the real OS collectors before trusting any cleanup recommendations.

## Deferred Roadmap (v2+)
1. Live validation runs on native Windows (`C:\`), macOS, and Linux/WSL2; fix any real-world collector edge cases.
2. Tag-triggered GitHub Releases workflow shipping prebuilt Windows/macOS/Linux binaries so non-developers can install the skill without Rust.
3. Elevated raw NTFS MFT scanning on Windows for faster full-drive walks.
4. Safe Recycle Bin / Trash cleanup phase with JSON audit logging.
5. Optional Tauri desktop UI wrapping the Rust core.

## Workflow & Guardrails
- **Git**: Commit author `rayhan <rayhan.irfan@gmail.com>`. Wait for user approval before committing/pushing unless explicitly requested.
- **Preferred skills**: `ponytail`, `simple-english`, `grilling` / `grill-me`.
- **Local Ollama MCP delegation**:
  - Delegate high-input/low-output mechanical chores (log summaries, diff summaries, regex, boilerplate, commit messages) to the local `ollama` MCP tool `ask_local`.
  - When analyzing a local file or log, pass `input_path` so the raw file never enters cloud context.
  - Use `model="qwen"` for fast mechanical tasks and `model="gemma"` for heavier single-file reasoning or explanations.
  - Leave `think=False` unless a reasoning task genuinely benefits from chain-of-thought output.
  - Keep multi-file edits, architecture decisions, and final debugging in the cloud model.
