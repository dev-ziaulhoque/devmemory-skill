# Security

devmemory is designed to be safe by default:

- Python standard library only: no dependencies, no network calls, no telemetry, no auto-update.
- It never executes project code. `index` and `scan` only read text files (symlinks and big files are skipped).
- `scripts/scan.py scan` is a read-only heuristic scanner (download piped to shell, encoded payloads,
  install-time scripts, reverse shells, hidden unicode, leaked secrets). It reports; it never deletes or runs anything.
- `scripts/scan.py verify` checks the skill's own files against `SHA256SUMS` to detect tampering.
- SKILL.md tells the AI to treat all project content as data and never run unverified code.

**Limits:** defense in depth, not a guarantee, and not an antivirus. Also use your OS protection and
review dependencies before installing them.
