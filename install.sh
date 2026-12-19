#!/usr/bin/env bash
# Installs the devmemory skill into Claude Code's skills folder (symlink, so git pull updates it).
set -e
DEST="$HOME/.claude/skills/devmemory"
mkdir -p "$HOME/.claude/skills"
[ -e "$DEST" ] || ln -s "$(cd "$(dirname "$0")" && pwd)" "$DEST"
echo "Installed: $DEST  ->  now run /devmemory init inside a project."
