#!/bin/sh
# Install SecureCode Guardian into a repository (macOS / Linux / Git Bash / WSL).
#   ./install.sh                      # current folder
#   ./install.sh /path/to/repo --ci --codeowners
#   ./install.sh . --ide all          # every IDE (default: Cursor, VS Code, Antigravity, Claude Code, Codex)
set -e
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:-.}"
[ $# -gt 0 ] && shift
TARGET="$(cd "$TARGET" && pwd)"

PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "Python 3.8+ is required (https://www.python.org/downloads/). Install it and re-run." >&2
  exit 1
fi
[ -d "$TARGET/.git" ] || echo "Note: $TARGET is not a git repository yet; the pre-commit hook will be skipped (git init, then re-run)."

"$PY" "$KIT_DIR/securecode/scg.py" install --repo "$TARGET" --copy-kit --ignore-files "$@"

echo ""
echo "Done. Try it:"
echo "  cd \"$TARGET\" && $PY .securecode/scg.py scan --all"
echo "  In your IDE chat: /security-review  (or ask: 'run a security review')"
