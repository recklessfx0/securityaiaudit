#!/usr/bin/env bash
# Install the security-audit pack.
#   ./INSTALL.sh /path/to/project            -> per-project install (drop-in, safe to re-run)
#   ./INSTALL.sh --global                    -> install once for ALL projects (~/.claude)
#   add --no-evals to leave out security-audit/evals/ (deliberately vulnerable benchmark code + fake secrets
#   that your own secret scanners / GitHub secret scanning would otherwise flag in the target repo)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
GLOBAL=0; EVALS=1; T=""
for a in "$@"; do
  case "$a" in
    --global) GLOBAL=1 ;;
    --no-evals) EVALS=0 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    -*) echo "unknown option: $a" >&2; exit 2 ;;
    *) T="$a" ;;
  esac
done

# Replace a previous install, but never delete a directory that is not ours.
replace_dir() { # replace_dir <src> <dst> <marker-file-inside>
  local src="$1" dst="$2" marker="$3"
  if [ -e "$dst" ] && [ ! -f "$dst/$marker" ]; then
    echo "refusing to overwrite $dst: it exists but is not a security-audit pack install" >&2; exit 1
  fi
  rm -rf "$dst"; cp -R "$src" "$dst"
}
install_pack() { # install_pack <pack-dest> <skills-dir> <commands-dir>
  replace_dir "$HERE/security-audit" "$1" 00-methodology.md
  [ "$EVALS" = 1 ] || rm -rf "$1/evals"
  replace_dir "$HERE/.claude/skills/security-audit" "$2/security-audit" SKILL.md
  cp "$HERE/.claude/commands/security-audit.md" "$3/security-audit.md"
  chmod +x "$1/tooling/run-scanners.sh" "$1/tooling/audit.py" 2>/dev/null || true
  [ -f "$1/evals/score.py" ] && chmod +x "$1/evals/score.py" 2>/dev/null || true
}

if [ "$GLOBAL" = 1 ]; then
  D="$HOME/.claude"; mkdir -p "$D/skills" "$D/commands"
  install_pack "$D/security-audit" "$D/skills" "$D/commands"
  echo "Global install done: $D (use /security-audit in any project)"; exit 0
fi

[ -n "$T" ] || { echo "usage: INSTALL.sh <project-dir> | --global  [--no-evals]" >&2; exit 2; }
[ -d "$T" ] || { echo "no such dir: $T" >&2; exit 1; }
T="$(cd "$T" && pwd)"
[ "$T" != "$HERE" ] || { echo "target is the pack itself; pick your project directory" >&2; exit 1; }
case "$T/" in "$HERE/"*) echo "target is inside the pack; pick a project directory outside $HERE" >&2; exit 1 ;; esac
mkdir -p "$T/.claude/skills" "$T/.claude/commands"
install_pack "$T/security-audit" "$T/.claude/skills" "$T/.claude/commands"
for f in AGENTS.md CLAUDE.md; do
  if [ -f "$T/$f" ]; then
    grep -q "security-audit/00-methodology.md" "$T/$f" || { printf '\n' >> "$T/$f"; cat "$HERE/$f" >> "$T/$f"; echo "appended audit block to existing $f"; }
  else cp "$HERE/$f" "$T/$f"; fi
done
# reports can contain sensitive details -> keep them out of git
if [ -d "$T/.git" ] || [ -f "$T/.gitignore" ]; then
  if ! grep -qx "security-audit-report/" "$T/.gitignore" 2>/dev/null; then
    [ -s "$T/.gitignore" ] && [ -n "$(tail -c1 "$T/.gitignore")" ] && printf '\n' >> "$T/.gitignore"   # no trailing newline
    echo "security-audit-report/" >> "$T/.gitignore"
  fi
fi
echo "Installed into $T. Start your agent there and run: /security-audit standard"
