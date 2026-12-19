---
name: devmemory
description: Lightweight per-project memory for AI coding assistants to save tokens. Sets up a .devmemory/ folder (code map, symbol index, progress, learnings, decisions) so the AI looks up file:line instead of re-reading whole files and keeps context across chats. Use when the user says "/devmemory", "setup project memory", "save tokens", "where did we leave off", "sync code map", "remember this rule", "record decision", or "token save korte chai".
---

# devmemory

Skill dir `$DM` = `~/.claude/skills/devmemory`. Python = `python3` (Windows: `python`).
Be brief with the user. Reply in the user's language (Bangla/English both fine).

Commands: `init` (default when `.devmemory/` is missing), `sync`, `find <name>`, `progress "<text>"`, `learn "<rule>"`, `decide "<decision>" ["<why>"]`, `status`.

## init
1. `python3 $DM/scripts/devmemory.py init "$PWD"` — creates `.devmemory/` from templates, builds `symbols.txt`, adds `.devmemory/symbols.txt` to `.gitignore`, appends a short pointer block to `CLAUDE.md` / `AGENTS.md`.
2. Existing project: fill `CODEMAP.md` cheaply — `git ls-files | head -300`, the top of `symbols.txt`, and only manifests (package.json, pubspec.yaml, ...). Group by feature: `- <feature> -> <path> -> <main symbols>`, max 150 lines, no line numbers. Fill `PATTERNS.md` (stack, run/test commands, conventions, max 40 lines). Never read the whole codebase.
3. Tell the user to start a new chat so the pointer block loads.

## Working rules (apply on every task once `.devmemory/` exists)
- At chat start read `PROGRESS.md` and `LEARNINGS.md` only.
- To locate code: `python3 $DM/scripts/devmemory.py find <name>` (gives `file:line`), then read just that range. Do not open files > 300 lines whole.
- Never read `node_modules`, build output, lock files, generated code (`*.g.dart`, `*.freezed.dart`, `dist/`, `build/`).
- When the user corrects you ("don't do X", "always Y"), run `learn` immediately.
- After each chunk of work, overwrite `PROGRESS.md` (≤12 lines: Done / In progress / Next / Open issues).
- Stay in scope: no unrequested refactors or long explanations.

## sync
Rebuild index (`devmemory.py index "$PWD"`), then `git diff --stat` since last sync; add new files to CODEMAP, delete lines for removed files, merge duplicate LEARNINGS (newest wins). List files > 600 lines as split candidates, do not split unasked.

## learn / decide / progress
`devmemory.py learn "<rule>"` · `devmemory.py decide "<decision>" "<why>"` · `devmemory.py progress "<text>"` — each appends to the right file with a date; confirm in one line.

## status
Show whether `.devmemory/` exists, line counts (`wc -l .devmemory/*.md`), symbol count.
