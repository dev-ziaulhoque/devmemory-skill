#!/usr/bin/env python3
"""Read-only security helpers for devmemory. Never executes, deletes or modifies anything.

  scan.py scan [project]   heuristic scan for suspicious code patterns
  scan.py verify           compare this skill's files with SHA256SUMS
"""
import hashlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IGNORE = {"node_modules", ".git", "build", "dist", ".dart_tool", ".next", "venv", ".venv",
          "Pods", ".gradle", "__pycache__", "coverage", ".devmemory"}
EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".dart", ".go", ".php", ".java", ".kt", ".swift",
       ".rs", ".rb", ".vue", ".sh", ".ps1", ".bat", ".cmd", ".json", ".yml", ".yaml",
       ".gradle", ".html"}

RULES = [
    ("download piped to shell", r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"),
    ("base64 payload executed", r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|eval\(\s*(atob|base64)"),
    ("eval/exec of dynamic data", r"\beval\(\s*[a-zA-Z_]|\bexec\(\s*(base64|compile|requests)"),
    ("npm install-time script", r'"(preinstall|postinstall|install)"\s*:'),
    ("powershell download/encoded cradle", r"-enc(odedcommand)?\s|DownloadString|Invoke-Expression"),
    ("reverse shell pattern", r"/dev/tcp/|\bnc\s+-e\b|bash\s+-i\s+>&"),
    ("very long base64 blob", r"[A-Za-z0-9+/=]{400,}"),
    ("hidden/bidi unicode", "[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]"),
    ("hardcoded secret", r"AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}"),
]
COMPILED = [(name, re.compile(rx, re.I)) for name, rx in RULES]


def scan(proj="."):
    found = 0
    for root, dirs, files in os.walk(proj):
        dirs[:] = [d for d in dirs if d not in IGNORE]
        for f in files:
            p = Path(root, f)
            if p.is_symlink() or p.suffix not in EXT:
                continue
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                text = p.read_text(errors="ignore")
            except OSError:
                continue
            for name, rx in COMPILED:
                m = rx.search(text)
                if m:
                    line = text.count("\n", 0, m.start()) + 1
                    print(f"[WARN] {name}: {p.relative_to(proj)}:{line}")
                    found += 1
    print(f"scan done: {found} finding(s). Heuristic only: review each, never run unknown code.")
    return found


def verify():
    sums = ROOT / "SHA256SUMS"
    if not sums.exists():
        sys.exit("SHA256SUMS missing")
    bad = 0
    for row in sums.read_text().splitlines():
        digest, name = row.split("  ", 1)
        f = ROOT / name
        if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != digest:
            print("MODIFIED:", name)
            bad += 1
    print("skill files OK" if not bad else f"{bad} file(s) changed since release")
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "scan":
        scan(sys.argv[2] if len(sys.argv) > 2 else ".")
    elif cmd == "verify":
        verify()
    else:
        sys.exit(__doc__)
