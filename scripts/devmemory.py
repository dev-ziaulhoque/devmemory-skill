#!/usr/bin/env python3
"""devmemory: tiny project-memory helper (stdlib only, no network).

  devmemory.py init  <project>
  devmemory.py index <project>
  devmemory.py find  <name> [project]
  devmemory.py learn|decide|progress "<text>" ["<why>"]   (run inside the project)
"""
import datetime
import os
import re
import shutil
import sys
from pathlib import Path

MEM = ".devmemory"
HERE = Path(__file__).resolve().parent
TEMPLATES = HERE.parent / "templates"
IGNORE = {"node_modules", ".git", "build", "dist", ".dart_tool", ".next", "venv", ".venv",
          "Pods", ".gradle", "__pycache__", "coverage", MEM}
SKIP_SUFFIX = (".g.dart", ".freezed.dart", ".min.js", ".lock")
EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".dart", ".go", ".php", ".java", ".kt", ".swift", ".rs", ".rb", ".vue"}

PATTERNS = [
    ("class", re.compile(r"^\s*(?:export\s+|abstract\s+|final\s+|public\s+|data\s+)*(?:class|mixin|enum|interface|struct|trait)\s+(\w+)")),
    ("fn", re.compile(r"^\s*(?:export\s+|async\s+|public\s+|private\s+|static\s+)*(?:function|def|fun|func|fn)\s+(\w+)")),
    ("fn", re.compile(r"^\s*(?:export\s+)?const\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>")),
    ("fn", re.compile(r"^\s{0,2}(?:Future|Stream|void|Widget|String|int|bool)(?:<[^>]*>)?\??\s+(\w+)\s*\(")),
]


def index_project(proj):
    out = []
    for root, dirs, files in os.walk(proj):
        dirs[:] = [d for d in dirs if d not in IGNORE]
        for f in files:
            p = Path(root, f)
            if p.suffix not in EXT or f.endswith(SKIP_SUFFIX) or p.is_symlink():
                continue
            try:
                if p.stat().st_size > 1_000_000:
                    continue
                lines = p.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                if len(line) > 300:
                    continue
                for kind, rx in PATTERNS:
                    m = rx.match(line)
                    if m:
                        out.append(f"{m.group(1)}\t{kind}\t{p.relative_to(proj)}:{n}")
                        break
    (Path(proj, MEM) / "symbols.txt").write_text("\n".join(out) + "\n")
    return len(out)


def block(name):
    return f"<!-- devmemory:start -->\n## devmemory\nProject memory is in `{MEM}/`. Read PROGRESS.md and LEARNINGS.md at chat start. " \
           f"Find code with `python3 ~/.claude/skills/devmemory/scripts/devmemory.py find <name>` and read only that line range. " \
           f"Update PROGRESS.md after each chunk of work.\n<!-- devmemory:end -->\n"


def init(proj):
    mem = Path(proj, MEM)
    mem.mkdir(exist_ok=True)
    for t in TEMPLATES.glob("*.md"):
        if not (mem / t.name).exists():
            shutil.copy(t, mem / t.name)
    n = index_project(proj)
    gi = Path(proj, ".gitignore")
    cur = gi.read_text() if gi.exists() else ""
    if f"{MEM}/symbols.txt" not in cur:
        gi.write_text(cur + ("\n" if cur and not cur.endswith("\n") else "") + f"{MEM}/symbols.txt\n")
    for name in ("CLAUDE.md", "AGENTS.md"):
        f = Path(proj, name)
        cur = f.read_text() if f.exists() else ""
        if "devmemory:start" not in cur:
            f.write_text(cur + ("\n" if cur else "") + block(name))
    print(f"devmemory ready: {n} symbols indexed. Start a NEW chat so the pointer loads.")


def find(name, proj="."):
    sym = Path(proj, MEM, "symbols.txt")
    if not sym.exists():
        sys.exit("no index; run init/index first")
    hits = [l for l in sym.read_text().splitlines() if name.lower() in l.split("\t")[0].lower()]
    print("\n".join(hits[:30]) or "no match")


def append(fname, line):
    f = Path(MEM, fname)
    if not f.parent.exists():
        sys.exit("run init first")
    with f.open("a") as fh:
        fh.write(f"- {datetime.date.today()}: {line}\n")
    print(f"saved to {f}")


def main(a):
    if len(a) < 2:
        sys.exit(__doc__)
    c = a[0]
    if c == "init":
        init(a[1])
    elif c == "index":
        print(index_project(a[1]), "symbols")
    elif c == "find":
        find(a[1], a[2] if len(a) > 2 else ".")
    elif c == "learn":
        append("LEARNINGS.md", a[1])
    elif c == "decide":
        append("DECISIONS.md", a[1] + (f" — why: {a[2]}" if len(a) > 2 else ""))
    elif c == "progress":
        Path(MEM, "PROGRESS.md").write_text(f"# Progress ({datetime.date.today()})\n{a[1]}\n")
        print("progress updated")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
