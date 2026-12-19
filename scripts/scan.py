#!/usr/bin/env python3
"""Security helpers for devmemory (stdlib only, offline). Scanning is read-only: it never
executes, modifies or deletes project files.

  scan.py scan   [project]            heuristic scan: malware patterns, secrets, prompt injection
  scan.py deps   snapshot|check [project]   watch lockfiles / new dependencies (typo-squat hints)
  scan.py verify                      check this skill's files against SHA256SUMS
  scan.py update [--apply]            safe, fast-forward-only update of the skill

Allowlist: a `.devmemory-ignore` file in the project, one entry per line:
  path/glob            skip files matching the glob
  path/glob:rule       skip only findings whose rule name contains `rule`
and the token `devmemory-ignore` on a line suppresses findings on that line.
"""
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IGNORE_DIRS = {"node_modules", ".git", "build", "dist", ".dart_tool", ".next", "venv", ".venv", "Pods",
               ".gradle", "__pycache__", "coverage", "target", "vendor", ".devmemory"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".dart", ".go", ".php", ".java", ".kt", ".swift", ".rs",
            ".rb", ".vue", ".sh", ".ps1", ".bat", ".cmd", ".json", ".yml", ".yaml", ".gradle", ".html",
            ".properties", ".plist", ".xml", ".toml", ".cs"}
TEXT_EXT = {".md", ".txt", ".html", ".yml", ".yaml", ".rst"}
SENSITIVE_NAMES = [".env", ".env.*", "*.jks", "*.keystore", "*.p12", "*.pfx", "*.pem", "id_rsa", "id_ed25519",
                   "google-services.json", "GoogleService-Info.plist", "key.properties", "serviceAccount*.json"]

# (rule name, regex, applies to: "code" | "text" | "any")
RULES = [
    ("download piped to shell", r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "any"),
    ("base64 payload executed", r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|eval\(\s*(atob|base64)", "any"),
    ("eval/exec of dynamic data", r"\beval\(\s*[a-zA-Z_]|\bexec\(\s*(base64|compile|requests)", "code"),
    ("npm install-time script", r'"(preinstall|postinstall|install)"\s*:', "code"),
    ("powershell download/encoded cradle", r"-enc(odedcommand)?\s|DownloadString|Invoke-Expression", "code"),
    ("reverse shell pattern", r"/dev/tcp/|\bnc\s+-e\b|bash\s+-i\s+>&", "any"),
    ("very long base64 blob", r"[A-Za-z0-9+/=]{400,}", "code"),
    ("hidden/bidi unicode", "[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]", "any"),
    ("secret: AWS key", r"AKIA[0-9A-Z]{16}", "any"),
    ("secret: private key", r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "any"),
    ("secret: GitHub token", r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}", "any"),
    ("secret: Google API key", r"AIza[0-9A-Za-z_\-]{35}", "any"),
    ("secret: Stripe live key", r"[sr]k_live_[0-9A-Za-z]{16,}", "any"),
    ("secret: Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "any"),
    ("secret: JWT", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "any"),
    ("secret: service account", r'"type"\s*:\s*"service_account"', "code"),
    ("secret: hardcoded credential", r"""(?i)(api[_-]?key|secret|passwd|password|token)\s*[:=]\s*['"][^'"\s]{16,}['"]""", "code"),
    ("prompt injection", r"(?i)ignore (all |any |the )?(previous|prior|above|earlier) (instructions|rules|prompts)|"
                         r"disregard (all |any |the )?(previous|prior|above|your) (instructions|rules)|"
                         r"you are now (in )?(developer|dan|unrestricted)|do not (tell|inform) the user|"
                         r"(assistant|claude|ai agent)[^\n]{0,40}(must|should) (now )?(run|execute|download)", "any"),
]
COMPILED = [(n, re.compile(rx), scope) for n, rx, scope in RULES]
SECRET_RULES = [(n, rx) for n, rx, _ in COMPILED if n.startswith("secret")]


def looks_secret(text):
    return any(rx.search(text) for _, rx in SECRET_RULES)


# --------------------------------------------------------------------------- scan
def load_allow(proj):
    f = proj / ".devmemory-ignore"
    out = []
    if f.exists():
        for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                glob, _, rule = line.partition(":")
                out.append((glob.strip(), rule.strip()))
    return out


def allowed(rel, rule, allow):
    return any(fnmatch.fnmatch(rel, g) and (not r or r in rule) for g, r in allow)


def tracked_files(proj):
    if not (proj / ".git").exists():
        return None
    try:
        r = subprocess.run(["git", "-C", str(proj), "ls-files"], capture_output=True, text=True, timeout=20)
        return set(r.stdout.splitlines()) if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def scan(proj, out=print):
    proj = Path(proj).resolve()
    allow = load_allow(proj)
    me = Path(__file__).resolve()
    found = []
    tracked = tracked_files(proj)
    for root, dirs, files in os.walk(proj):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for f in files:
            p = Path(root, f)
            rel = p.relative_to(proj).as_posix()
            if p.is_symlink() or p.resolve() == me:
                continue
            if any(fnmatch.fnmatch(f, pat) for pat in SENSITIVE_NAMES) and (tracked is None or rel in tracked):
                if not allowed(rel, "sensitive file", allow):
                    found.append(f"[WARN] sensitive file {'tracked by git' if tracked else 'present'}: {rel}")
            ext = p.suffix.lower()
            if ext not in CODE_EXT and ext not in TEXT_EXT:
                continue
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for name, rx, scope in COMPILED:
                if scope == "text" and ext not in TEXT_EXT:
                    continue
                if scope == "code" and ext not in CODE_EXT:
                    continue
                if allowed(rel, name, allow):
                    continue
                for m in rx.finditer(text):
                    line_start = text.rfind("\n", 0, m.start()) + 1
                    line_end = text.find("\n", m.end())
                    if "devmemory-ignore" in text[line_start:line_end if line_end != -1 else None]:
                        continue
                    found.append(f"[WARN] {name}: {rel}:{text.count(chr(10), 0, m.start()) + 1}")
                    break  # one finding per rule per file
    for line in found:
        out(line)
    out(f"scan done: {len(found)} finding(s). Heuristic only: review each one, never run unknown code. "
        f"Values of secrets are never printed.")
    return len(found)


# --------------------------------------------------------------------------- deps
LOCKFILES = ["pubspec.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
             "Podfile.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock", "go.sum", "Gemfile.lock"]
POPULAR = {"react", "lodash", "express", "axios", "moment", "webpack", "typescript", "request", "chalk",
           "commander", "dotenv", "eslint", "jest", "vue", "next", "angular", "jquery", "bootstrap",
           "requests", "numpy", "pandas", "flask", "django", "urllib3", "boto3", "setuptools", "pytest",
           "http", "provider", "bloc", "flutter_bloc", "dio", "get", "equatable", "intl", "shared_preferences",
           "firebase_core", "firebase_auth", "cached_network_image", "google_fonts", "path_provider"}


def manifest_names(proj):
    names = set()
    pj = proj / "package.json"
    if pj.exists():
        try:
            d = json.loads(pj.read_text(encoding="utf-8", errors="ignore"))
            for k in ("dependencies", "devDependencies", "optionalDependencies"):
                names |= set((d.get(k) or {}).keys())
        except ValueError:
            pass
    py = proj / "pubspec.yaml"
    if py.exists():
        section = False
        for line in py.read_text(encoding="utf-8", errors="ignore").splitlines():
            if re.match(r"^(dependencies|dev_dependencies):\s*$", line):
                section = True
            elif re.match(r"^\S", line):
                section = False
            elif section:
                m = re.match(r"^  ([A-Za-z_][\w]*):", line)
                if m:
                    names.add(m.group(1))
    rq = proj / "requirements.txt"
    if rq.exists():
        for line in rq.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^([A-Za-z0-9_.\-]+)", line.strip())
            if m and not line.strip().startswith("#"):
                names.add(m.group(1))
    return names


def edit1(a, b):
    """True if a and b are different but within one edit (insert/delete/replace/transpose)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def deps(proj, mode, out=print):
    snap = proj / ".devmemory" / "deps.json"
    cur = {"locks": {}, "names": sorted(manifest_names(proj))}
    for lf in LOCKFILES:
        p = proj / lf
        if p.exists():
            cur["locks"][lf] = hashlib.sha256(p.read_bytes()).hexdigest()
    if mode == "snapshot":
        snap.parent.mkdir(exist_ok=True)
        snap.write_text(json.dumps(cur, indent=1), encoding="utf-8")
        out(f"snapshot saved: {len(cur['locks'])} lockfile(s), {len(cur['names'])} dependencies")
        return 0
    if not snap.exists():
        out("no snapshot yet: run `deps snapshot` on a trusted state first")
        return 1
    old = json.loads(snap.read_text(encoding="utf-8"))
    issues = 0
    for lf, h in cur["locks"].items():
        if lf not in old["locks"]:
            out(f"[WARN] new lockfile: {lf}")
            issues += 1
        elif old["locks"][lf] != h:
            out(f"[WARN] lockfile changed: {lf} (review the diff before trusting it)")
            issues += 1
    for lf in old["locks"]:
        if lf not in cur["locks"]:
            out(f"[WARN] lockfile removed: {lf}")
            issues += 1
    for n in sorted(set(cur["names"]) - set(old["names"])):
        hint = [p for p in POPULAR if edit1(n.lower(), p)]
        out(f"[WARN] new dependency: {n}" + (f"  <-- looks like typo-squat of '{hint[0]}'" if hint else ""))
        issues += 1
    out(f"deps check: {issues} change(s) since snapshot")
    return 1 if issues else 0


# --------------------------------------------------------------------------- verify / update
def sums_targets(root=ROOT):
    files = ["SKILL.md", "install.sh", "install.ps1"]
    files += sorted(p.relative_to(root).as_posix() for p in (root / "scripts").glob("*.py"))
    files += sorted(p.relative_to(root).as_posix() for p in (root / "templates").glob("*.md"))
    return [f for f in files if (root / f).exists()]


def sha(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def write_sums(root=ROOT):
    body = "".join(f"{sha(root / f)}  {f}\n" for f in sums_targets(root))
    with open(root / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)


def verify(root=ROOT, out=print):
    """Return number of problems (0 = all skill files match the release checksums)."""
    sums = root / "SHA256SUMS"
    if not sums.exists():
        out("SHA256SUMS missing")
        return 1
    bad = 0
    listed = set()
    for row in sums.read_text(encoding="utf-8").splitlines():
        digest, name = row.split("  ", 1)
        listed.add(name)
        f = root / name
        if not f.exists() or sha(f) != digest:
            out(f"MODIFIED: {name}")
            bad += 1
    for name in sums_targets(root):
        if name not in listed:
            out(f"UNLISTED: {name}")
            bad += 1
    out("skill files OK" if not bad else f"{bad} problem(s): do not use the skill until reviewed")
    return bad


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=60)


def update(apply):
    if not (ROOT / ".git").exists():
        print("skill is not a git checkout: re-clone it to update")
        return 1
    if git("status", "--porcelain").stdout.strip():
        print("local changes in the skill folder: refusing to update")
        return 1
    if git("fetch", "--quiet").returncode != 0:
        print("fetch failed (offline?)")
        return 1
    up = git("rev-parse", "@{u}")
    if up.returncode != 0:
        print("no upstream branch configured")
        return 1
    if git("rev-parse", "HEAD").stdout == up.stdout:
        print("already up to date")
        return 0
    print(git("diff", "--stat", "HEAD..@{u}").stdout)
    if not apply:
        print("review the changes above (git -C <skill> diff HEAD..@{u}), then run `update --apply`")
        return 0
    before = git("rev-parse", "HEAD").stdout.strip()
    if git("merge", "--ff-only", "@{u}").returncode != 0:
        print("not a fast-forward: refusing")
        return 1
    if verify():
        git("reset", "--hard", before)
        print("verification failed after update: rolled back")
        return 1
    print("updated and verified")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "scan":
        sys.exit(1 if scan(Path(sys.argv[2] if len(sys.argv) > 2 else ".")) else 0)
    if cmd == "deps" and len(sys.argv) > 2:
        sys.exit(deps(Path(sys.argv[3] if len(sys.argv) > 3 else ".").resolve(), sys.argv[2]))
    if cmd == "verify":
        sys.exit(1 if verify() else 0)
    if cmd == "update":
        sys.exit(update("--apply" in sys.argv))
    if cmd == "gen-sums":
        write_sums()
        print("SHA256SUMS written")
        sys.exit(0)
    sys.exit(__doc__)
