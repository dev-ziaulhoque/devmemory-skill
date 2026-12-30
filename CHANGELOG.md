# Changelog

## v1.1.0 - 2026-12-30
- Writing rules and `message check` for client-facing text.

## v1.0.1 - 2026-12-30
Security release. Please update.
- Scanning a hostile repository could run a program named in its git config. Fixed.
- `init`, `index` and `deps` could write through symlinks outside their target. Fixed.
- Crafted files could hang the scanner or hide from it. Added `--strict`, more file types and patterns.
- Cached bytecode in the skill folder is no longer loaded; `verify` flags unlisted files.

## v1.0.0 - 2026-12-19
- Per-project memory: `.devmemory/` with code map, patterns, progress, learnings, decisions.
- Symbol index (`name -> file:line`) for Python, JS/TS, Dart, PHP, Java/Kotlin, Swift, Go, Rust, Ruby, C#, Vue/Svelte; respects `.gitignore`, skips symlinks and big files, incremental re-index.
- Idempotent `init`, clean `uninstall [--purge]`, refuses to run on home or root.
- Security: read-only `scan` (malware patterns, 10+ secret formats, sensitive files, prompt injection), `.devmemory-ignore` allowlist, `deps snapshot|check` with typo-squat hints, `verify` (SHA256SUMS), safe `update` (fast-forward only, auto-verify, rollback).
- Notes refuse secret-looking text.
- Cross-platform installers (`install.sh`, `install.ps1`), CI on Linux, macOS and Windows, release workflow, pre-commit hook.
