# Contributing

## Setup
```bash
git config core.hooksPath .githooks     # regenerates SHA256SUMS and runs tests on every commit
python3 -m unittest discover -s tests -v
```

## Rules
- Python standard library only. No network calls, no telemetry, no auto-update, no install-time scripts.
- Scanning and indexing must stay read-only and must never execute project code.
- Every change needs a test. The self scan (`python3 scripts/devmemory.py scan .`) must stay clean.
- Changing any skill file changes `SHA256SUMS`; the pre-commit hook does this for you.
- Work on a branch and open a pull request; CI must pass on Linux, macOS and Windows.

## Releasing
1. Bump `VERSION`, add a section to `CHANGELOG.md`.
2. Commit, then tag and push: `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`
   (use `-a` if you have no signing key). The release workflow tests, verifies and publishes `SHA256SUMS`.

## Threat model
Protects against: malicious content in a project steering the AI (prompt injection), accidentally
leaked secrets, suspicious scripts and lookalike packages, and tampering with this skill.
Does not protect against: malware that is already running on your machine, a compromised OS, or
malicious code that avoids every pattern the scanner knows. Use OS protection too.
