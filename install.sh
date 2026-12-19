#!/usr/bin/env bash
# Installs devmemory for Claude Code on macOS / Linux / Windows Git Bash.
# Uses a symlink (git pull updates it); falls back to a copy if symlinks are unavailable.
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="${HOME}/.claude/skills/devmemory"
mkdir -p "${HOME}/.claude/skills"
if [ -e "$DEST" ] || [ -L "$DEST" ]; then
  echo "Already installed: $DEST"
else
  ln -s "$SRC" "$DEST" 2>/dev/null || cp -R "$SRC" "$DEST"
  echo "Installed: $DEST"
fi
PY=python3; command -v python3 >/dev/null 2>&1 || PY=python
"$PY" "$DEST/scripts/devmemory.py" verify
echo "Now run /devmemory init inside a project."
