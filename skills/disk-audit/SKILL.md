---
name: disk-audit
description: Audit disk usage on Windows, macOS, or Linux by running the read-only disk-audit CLI and explaining its JSON facts with Safe, Check First, and Keep labels. Use when the user asks what is taking up disk space, whether a folder is safe to delete, or how to free up space without risking system or personal files.
---
# Disk Audit

`disk-audit` is a read-only CLI that inspects a drive, collects live OS state, and prints JSON findings with risk labels (`safe`, `check_first`, `keep`). Your job is to run the command, read the JSON facts, and explain the findings in plain English. Do not delete files yourself.

## Procedure

1. Make sure that `disk-audit` is available by running `disk-audit --version`.
2. If `disk-audit` is not installed, tell the user that the binary is missing and show how to build it from the repo with `cargo build --release` (or install a prebuilt release binary once available). Stop instead of guessing which files are safe to delete.
3. Run the scan on the target path (omit `PATH` to scan the default system drive on Windows or `HOME` on Linux and macOS):

```sh
disk-audit scan [PATH] --top 20
```

4. Read `checks` first. If any check has `"ok": false`, tell the user which check failed and explain that affected items fail closed to `check_first`.
5. Group your explanation by label and sort by `size_bytes` descending:
   - `safe`: explain what the item is, its size, and the `evidence` and `suggested_action` fields.
   - `check_first`: state every reason why it cannot be marked `safe` yet, and tell the user what to inspect first.
   - `keep`: explain why removing it risks personal media, redirected user folders, or OS power state.
6. List the largest entries from `top_unknown_folders` separately as `check_first`, and note any `error_count` greater than 0.

## Safety Rules

- Keep the audit read-only. Do not run delete commands or remove registry keys unless the user explicitly asks after reviewing the report.
- When the user decides to clean up an item, prefer Recycle Bin or Trash over permanent deletion.
- Prefer official OS commands for system items (for example `powercfg /h off` on Windows, `brew cleanup` on macOS, or `npm cache clean --force` for npm caches).
- Do not invent facts that are not in the JSON output. If a folder is missing from `findings` or marked `check_first`, keep that uncertainty visible.
- Note that GPU shader caches are safe to clear, but games may stutter briefly while shaders rebuild on the next launch.
