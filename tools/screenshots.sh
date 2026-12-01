#!/bin/zsh
# Takes the README screenshots (docs/screenshots/light and dark) from the demo databases.
# Usage: tools/screenshots.sh [light|dark]   (default: both)
#
# Needs: AgentBroker in /Applications, not running; the demo databases in
# "/Users/Shared/AgentBroker Demo/" (Demo.psafe3, Work.psafe3, password shots-demo-2026);
# Accessibility and Screen Recording permission for the terminal.
#
# Your prefs are exported first and always imported back (even on failure or Ctrl-C), and
# recent files and the last session are emptied for the run so no real database paths
# appear in a screenshot. The app runs with a temporary, empty access log
# (--temporary-access-log), so your own requests never show in the log screenshot. It checks afterwards that your recent files came back.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOMAIN=app.agentbroker.AgentBroker
PROC='AgentBroker.app/Contents/MacOS/AgentBroker'
BACKUP="$ROOT/.scratch/screenshots-prefs-backup.plist"
pgrep -f "$PROC" >/dev/null && { echo "AgentBroker is running; quit it first." >&2; exit 1; }
[[ -f "/Users/Shared/AgentBroker Demo/Demo.psafe3" ]] || { echo "Demo databases missing from /Users/Shared/AgentBroker Demo/." >&2; exit 1; }

mkdir -p "$ROOT/.scratch"
defaults export $DOMAIN "$BACKUP" || exit 1
BEFORE=$(defaults read $DOMAIN MRUFiles 2>/dev/null; defaults read $DOMAIN DisplayMode 2>/dev/null)

restore() {
  osascript -e 'tell application "AgentBroker" to quit' >/dev/null 2>&1
  for _ in {1..40}; do pgrep -f "$PROC" >/dev/null || break; sleep 0.25; done
  if pgrep -f "$PROC" >/dev/null; then
    echo "AgentBroker is still running, so your prefs weren't restored. Quit it, then run:" >&2
    echo "  defaults import $DOMAIN \"$BACKUP\"" >&2
    return 1
  fi
  defaults import $DOMAIN "$BACKUP"
  AFTER=$(defaults read $DOMAIN MRUFiles 2>/dev/null; defaults read $DOMAIN DisplayMode 2>/dev/null)
  if [[ "$AFTER" != "$BEFORE" ]]; then
    echo "Recent files or display mode differ from before the run. Backup: $BACKUP" >&2; return 1
  fi
  rm -f "$BACKUP"; echo "Prefs restored."
}
trap 'restore; trap - EXIT; exit' EXIT INT TERM

defaults write $DOMAIN MRUFiles -array
defaults write $DOMAIN LastSessionDatabases -array
defaults write $DOMAIN StartHidden -bool false
defaults write $DOMAIN ReopenAllDatabases -bool false

(( $# )) || set -- light dark   # zsh doesn't split "${@:-light dark}" into two words
for mode in "$@"; do
  zsh "$ROOT/tools/shots/run.sh" "$mode" || { echo "$mode run failed" >&2; exit 1; }
  pgrep -f "$PROC" >/dev/null && { echo "$mode run left AgentBroker open" >&2; exit 1; }
done
