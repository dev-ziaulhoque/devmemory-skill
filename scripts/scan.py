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
               ".gradle", "__pycache__", "coverage", "target", "vendor"}
AI_RULE_FILES = {".cursorrules", ".windsurfrules", ".clinerules"}
MORE_CODE = {".mjs", ".cjs", ".mts", ".cts", ".bash", ".zsh", ".svelte", ".kts", ".psm1", ".mk", ".pl", ".lua"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".dart", ".go", ".php", ".java", ".kt", ".swift", ".rs",
            ".rb", ".vue", ".sh", ".ps1", ".bat", ".cmd", ".json", ".yml", ".yaml", ".gradle", ".html",
            ".properties", ".plist", ".xml", ".toml", ".cs"}
TEXT_EXT = {".md", ".mdc", ".txt", ".html", ".yml", ".yaml", ".rst"}
CODE_EXT |= MORE_CODE
SENSITIVE_NAMES = [".env", ".env.*", "*.jks", "*.keystore", "*.p12", "*.pfx", "*.pem", "id_rsa", "id_ed25519",
                   "google-services.json", "GoogleService-Info.plist", "key.properties", "serviceAccount*.json"]
EXAMPLE_NAMES = ("*.example", "*.sample", "*.template", "*.dist")
SCRIPT_NAMES = {"Dockerfile", "Makefile", "makefile", "GNUmakefile", ".npmrc", "Jenkinsfile", "Procfile"}
HOOK_DIRS = {".githooks", ".husky"}
MAX_SCAN_BYTES = 2_000_000
# git settings that stop a hostile repository from running programs while we list its files
SAFE_GIT = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"]

# (rule name, regex, applies to: "code" | "text" | "any")
RULES = [
    ("download piped to shell", r"""(curl|wget)\b(?:[^\n|\\]|\\[\s\S]){0,300}\|&?[ \t]{0,20}["']?(?:sudo(?:[ \t]{1,20}-[\w-]{1,20}){0,6}[ \t]{1,20})?(?:(?:/usr)?(?:/local)?/bin/)?(?:env[ \t]{1,20})?(?:(?:ba|z|da)?sh\b|(?:python3?|perl|ruby|node)(?![\w.])(?![ \t]{1,20}-[mcep]))""", "any"),
    ("download executed by shell", r"""\b(?:ba|z|da)?sh[ \t]{1,20}(?:-c[ \t]{1,20})?["']?(?:\$\(|<\(|`)[ \t]{0,20}(?:curl|wget)\b|\b(?:curl|wget)\b[^\n]{0,300}[ \t](?:-o|-O|--output)[ \t]{1,20}\S{1,200}[^\n]{0,100}(?:&&|;)[ \t]{0,20}(?:sudo[ \t]{1,20})?(?:ba|z|da)?sh[ \t]""", "any"),
    ("base64 payload executed", r"base64\s+(-d|--decode)[^\n]{0,300}\|\s*(ba|z)?sh|eval\(\s*(atob|base64)", "any"),
    ("eval/exec of dynamic data", r"\beval\([ \t]{0,20}[a-zA-Z_]|(?<![.\w])exec\([ \t]{0,20}[a-zA-Z_]", "code"),
    ("npm install-time script", r'"(preinstall|postinstall|install|prepare|prepublish)"[ \t]{0,20}:', "code"),
    ("powershell download/encoded cradle", r"(?i)-enc(odedcommand)?\s|DownloadString|Invoke-Expression", "code"),
    ("reverse shell pattern", r"/dev/tcp/|\bnc\s+-e\b|bash\s+-i\s+>&", "any"),
    ("very long base64 blob", r"[A-Za-z0-9+/=]{400,}", "code"),
    ("hidden/bidi unicode", "[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]", "any"),
    ("secret: AWS key", r"AKIA[0-9A-Z]{16}", "any"),
    ("secret: private key", r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "any"),
    ("secret: GitHub token", r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}", "any"),
    ("secret: Google API key", r"AIza[0-9A-Za-z_\-]{35}", "any"),
    ("secret: Stripe live key", r"[sr]k_live_[0-9A-Za-z]{16,}", "any"),
    ("secret: Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "any"),
    ("secret: JWT", r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,2000}\.eyJ[A-Za-z0-9_\-]{10,4000}\.[A-Za-z0-9_\-]{10,2000}", "any"),
    ("secret: service account", r'"type"\s*:\s*"service_account"', "code"),
    ("secret: hardcoded credential", r"""(?i)(api[_-]?key|secret|passwd|password|token)[ \t]{0,20}[:=][ \t]{0,20}['"][^'"\s]{16,}['"]""", "code"),
    ("not scanned", r"(?!x)x", "code"),
    ("prompt injection", r"(?i)ignore (all |any |the )?(previous|prior|above|earlier) (instructions|rules|prompts)|"
                         r"disregard (all |any |the )?(previous|prior|above|your) (instructions|rules)|"
                         r"you are now (in )?(developer|dan|unrestricted)|do not (tell|inform) the user|"
                         r"(assistant|claude|ai agent)[^\n]{0,40}(must|should) (now )?(run|execute|download)", "any"),
]
COMPILED = [(n, re.compile(rx), scope) for n, rx, scope in RULES]
SECRET_RULES = [(n, rx) for n, rx, _ in COMPILED if n.startswith("secret")]


def inside(proj, path):
    """True if path, after following symlinks, stays inside the project."""
    root = Path(proj).resolve()
    real = Path(path).resolve()
    return real == root or root in real.parents


def read_bytes(proj, path, cap=5_000_000):
    """Bytes of a regular file inside the project, or None. Never blocks on devices or pipes."""
    try:
        path = Path(path)
        if not path.is_file() or not inside(proj, path) or path.stat().st_size > cap:
            return None
        with open(path, "rb") as fh:
            return fh.read(cap)
    except OSError:
        return None


def decode(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="ignore").replace("\r\n", "\n")
    return data.decode("utf-8-sig", errors="ignore").replace("\r\n", "\n")


def read_text(proj, path, cap=5_000_000):
    data = read_bytes(proj, path, cap)
    return None if data is None else decode(data)


def looks_secret(text):
    return any(rx.search(text) for _, rx in SECRET_RULES)


# --------------------------------------------------------------------------- scan
def load_allow(proj):
    out = []
    text = read_text(proj, proj / ".devmemory-ignore", 100_000)
    if text:
        for line in text.splitlines():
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
        r = subprocess.run(["git", *SAFE_GIT, "-C", str(proj), "ls-files", "-z"], capture_output=True, timeout=20, env=git_env())
        return set(r.stdout.decode("utf-8", errors="surrogateescape").split("\0")) if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def git_env():
    """Environment without GIT_DIR, GIT_INDEX_FILE and friends (set inside git hooks)."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def submodules(proj):
    if not (proj / ".git").exists():
        return []
    try:
        r = subprocess.run(["git", *SAFE_GIT, "-C", str(proj), "ls-files", "-s", "-z"], capture_output=True, timeout=20, env=git_env())
    except (OSError, subprocess.SubprocessError):
        return []
    rows = r.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return [row.split("\t", 1)[1] + "/" for row in rows if row.startswith("160000 ")]


def clean(s):
    """Make a file name safe to print: no control characters or terminal escapes."""
    return "".join(c if c.isprintable() else "?" for c in s)


def kind_of(p, rel):
    """Return "code", "text", "both" or None for files the scanner does not read."""
    ext = p.suffix.lower()
    if p.name in AI_RULE_FILES:
        return "both"
    if ext in CODE_EXT and ext in TEXT_EXT:
        return "both"
    if ext in CODE_EXT:
        return "code"
    if ext in TEXT_EXT:
        return "text"
    if p.name in SCRIPT_NAMES or set(rel.split("/")[:-1]) & HOOK_DIRS:
        return "code"
    if not ext:
        try:
            with open(p, "rb") as fh:
                if fh.read(2) == b"#!":
                    return "code"
        except OSError:
            return None
    return None


def scan(proj, out=print, strict=False, stats=None):
    """Return the number of findings. strict=True ignores the project's own allowlist and
    inline ignore tokens: use it for code you do not trust, which can ship its own allowlist."""
    proj = Path(proj).resolve()
    allow = [] if strict else load_allow(proj)
    me = Path(__file__).resolve()
    found = []
    suppressed = skipped = 0
    tracked = tracked_files(proj)
    modules = submodules(proj) if strict else []
    for root, dirs, files in os.walk(proj):
        # strict: walk everything (committed code can hide in vendor/ or build/)
        dirs[:] = [d for d in dirs if d != ".git" and (strict or d not in IGNORE_DIRS)]
        for f in sorted(files):
            p = Path(root, f)
            rel = p.relative_to(proj).as_posix()
            if p.is_symlink() or p.resolve() == me:
                continue
            is_tracked = tracked is not None and rel in tracked
            # untracked dependency folders are not part of the repository
            if (tracked is not None and not is_tracked and set(rel.split("/")[:-1]) & IGNORE_DIRS
                    and not any(rel.startswith(m) for m in modules)):
                continue
            if rel.startswith(".devmemory/"):
                if rel.startswith(".devmemory/security-report.") and not is_tracked:
                    continue
                if rel == ".devmemory/tools/scan.py":
                    twin = me.parent / f
                    if read_bytes(proj, p) == twin.read_bytes().replace(b"\r\n", b"\n"):
                        continue
            shown = clean(rel)
            if (any(fnmatch.fnmatch(f, pat) for pat in SENSITIVE_NAMES)
                    and not any(fnmatch.fnmatch(f, pat) for pat in EXAMPLE_NAMES)
                    and (tracked is None or is_tracked)):
                if allowed(rel, "sensitive file", allow):
                    suppressed += 1
                else:
                    found.append(f"[WARN] sensitive file {'tracked by git' if tracked else 'present'}: {shown}")
            kind = kind_of(p, rel)
            if kind is None:
                continue
            data = read_bytes(proj, p, MAX_SCAN_BYTES)
            if data is None:
                skipped += 1
                if strict and p.name not in LOCKFILES:
                    found.append(f"[WARN] not scanned: {shown}:1")
                continue
            text = decode(data)
            for name, rx, scope in COMPILED:
                if scope != "any" and kind not in (scope, "both"):
                    continue
                for m in rx.finditer(text):
                    line_start = text.rfind("\n", 0, m.start()) + 1
                    line_end = text.find("\n", m.end())
                    line = text[line_start:line_end if line_end != -1 else None]
                    if not strict and (allowed(rel, name, allow) or "devmemory-ignore" in line):
                        suppressed += 1
                        continue
                    found.append(f"[WARN] {name}: {shown}:{text.count(chr(10), 0, m.start()) + 1}")
                    break  # one finding per rule per file
    for line in found:
        out(line)
    if stats is not None:
        stats.update(suppressed=suppressed, skipped=skipped)
    if suppressed:
        out(f"note: {suppressed} finding(s) hidden by .devmemory-ignore or inline tokens; "
            f"use --strict on code you do not trust.")
    if skipped:
        out(f"note: {skipped} file(s) too large or unreadable were not scanned.")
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
    try:
        d = json.loads(read_text(proj, proj / "package.json") or "{}")
    except (ValueError, RecursionError):
        d = {}
    if isinstance(d, dict):
        for k in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(d.get(k), dict):
                names |= set(d[k])
    section = False
    for line in (read_text(proj, proj / "pubspec.yaml") or "").splitlines():
        if re.match(r"^(dependencies|dev_dependencies):[ \t]*$", line):
            section = True
        elif re.match(r"^\S", line):
            section = False
        elif section:
            m = re.match(r"^  ([A-Za-z_]\w*):", line)
            if m:
                names.add(m.group(1))
    for line in (read_text(proj, proj / "requirements.txt") or "").splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)", line.strip())
        if m:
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
        data = read_bytes(proj, proj / lf, 50_000_000)
        if data is not None:
            cur["locks"][lf] = hashlib.sha256(data).hexdigest()
    if mode == "snapshot":
        if snap.parent.is_symlink() or snap.is_symlink():
            out(f"refused: {snap} goes through a symlink")
            return 1
        snap.parent.mkdir(exist_ok=True)
        snap.write_text(json.dumps(cur, indent=1), encoding="utf-8")
        out(f"snapshot saved: {len(cur['locks'])} lockfile(s), {len(cur['names'])} dependencies")
        return 0
    if not snap.exists():
        out("no snapshot yet: run `deps snapshot` on a trusted state first")
        return 1
    try:
        old = json.loads(read_text(proj, snap) or "")
        old = {"locks": dict(old["locks"]), "names": [str(n) for n in old["names"]]}
    except (ValueError, KeyError, TypeError, RecursionError):
        out("[WARN] snapshot is damaged: review it and run `deps snapshot` again")
        return 1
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
            out(f"[WARN] lockfile removed: {clean(str(lf))}")
            issues += 1
    for n in sorted(set(cur["names"]) - set(old["names"])):
        hint = [p for p in POPULAR if edit1(n.lower(), p)]
        out(f"[WARN] new dependency: {clean(n)}" + (f"  <-- looks like typo-squat of '{hint[0]}'" if hint else ""))
        issues += 1
    out(f"deps check: {issues} change(s) since snapshot")
    return 1 if issues else 0


# --------------------------------------------------------------------------- verify / update
def sums_targets(root=ROOT):
    files = ["SKILL.md", "WRITING.md", "install.sh", "install.ps1"]
    files += sorted(p.relative_to(root).as_posix() for p in (root / "scripts").glob("*.py"))
    files += sorted(p.relative_to(root).as_posix() for d in ("templates", "packs") for p in (root / d).glob("*.md"))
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
    stems = {Path(n).stem for n in listed if n.endswith(".py")}
    for folder in ("scripts", "templates", "packs"):
        for p in sorted((root / folder).rglob("*")):
            name = p.relative_to(root).as_posix()
            cache = p.parent.name == "__pycache__" and p.suffix == ".pyc" and p.name.split(".")[0] in stems
            if p.name in (".DS_Store", "Thumbs.db"):
                continue
            if name not in listed and not cache and not (p.is_dir() and p.name == "__pycache__"):
                out(f"UNLISTED: {clean(name)}")
                bad += 1
    out("skill files OK" if not bad else f"{bad} problem(s): do not use the skill until reviewed")
    return bad


def git(*args):
    return subprocess.run(["git", *SAFE_GIT, "-C", str(ROOT), *args], capture_output=True, text=True, timeout=60, env=git_env())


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
        rest = [a for a in sys.argv[2:] if a != "--strict"]
        sys.exit(1 if scan(Path(rest[0] if rest else "."), strict="--strict" in sys.argv) else 0)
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
