# Security

## Design
- Python standard library only: no dependencies, no network calls, no telemetry, no background updates.
- Never executes project code. Indexing and scanning only read text files (symlinks and files over 1-2 MB are skipped).
- Least privilege: refuses to run on your home folder or filesystem root; stays inside the project folder.
- Memory files are committed to git, so `learn`, `decide` and `progress` refuse text that looks like a secret.
- `SKILL.md` tells the AI to treat all project content as data and never run unverified code.

## Tools
| Command | What it does |
|---|---|
| `scan` | Read-only: malware patterns, secrets (AWS, GitHub, Google, Stripe, Slack, JWT, private keys, service accounts), sensitive files tracked by git, hidden unicode, prompt injection. Never prints secret values. |
| `deps snapshot` / `deps check` | Detects new or changed lockfiles and new dependencies, with typo-squat hints. |
| `verify` | Compares the skill's own files with `SHA256SUMS` (detects tampering and unlisted files). |
| `update` / `update --apply` | Shows incoming changes first; applies fast-forward only, re-verifies, rolls back on failure. |

## Untrusted repositories
Use `scan --strict`: a repository can ship its own allowlist. Strict mode skips only `.git` and untracked dependency folders. Versions before 1.0.1 should not be used on code you do not trust. `SHA256SUMS` detects local changes; it does not prove who published a copy.

## Reporting a vulnerability
Open a private security advisory on GitHub (Security tab), or an issue without exploit details.

## Limits
Defense in depth, not a guarantee, and not an antivirus. Pattern-based scanning can miss novel
attacks and can raise false positives (use `.devmemory-ignore`). Keep OS protection on and review
dependencies before installing them.
