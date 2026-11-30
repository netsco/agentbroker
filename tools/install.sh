#!/bin/zsh
# Installs AgentBroker into /Applications and reopens it.
# Usage: tools/install.sh               build Release (team from $DEVELOPMENT_TEAM, default 5KJQP43K75) and install it
#        tools/install.sh PATH.app      install an app you already have, e.g. App/build-dist/export/AgentBroker.app
# Quits the running copy politely first; if it won't quit (a sheet or unsaved changes), stops and says so.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TEAM="${DEVELOPMENT_TEAM:-5KJQP43K75}"
DEST=/Applications/AgentBroker.app
PROC='AgentBroker.app/Contents/MacOS/AgentBroker'

if [[ $# -ge 1 ]]; then
  APP="${1%/}"
else
  cd "$ROOT/App"
  xcodegen generate -q
  xcodebuild -project AgentBroker.xcodeproj -scheme AgentBroker -configuration Release -derivedDataPath build-release \
    DEVELOPMENT_TEAM="$TEAM" -allowProvisioningUpdates build -quiet
  APP="$ROOT/App/build-release/Build/Products/Release/AgentBroker.app"
fi
[[ -d "$APP" ]] || { echo "No app at $APP" >&2; exit 1; }

if pgrep -f "$PROC" >/dev/null; then
  osascript -e 'tell application "AgentBroker" to quit' >/dev/null 2>&1 || true
  for _ in {1..40}; do pgrep -f "$PROC" >/dev/null || break; sleep 0.25; done
  if pgrep -f "$PROC" >/dev/null; then
    echo "AgentBroker didn't quit (probably a sheet or unsaved changes is open). Quit it, then run this again." >&2
    exit 2
  fi
fi

ditto "$APP" "$DEST"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$DEST"
pluginkit -a "$DEST/Contents/PlugIns/AgentBrokerAutoFill.appex"
open "$DEST"
echo "Installed $(defaults read "$DEST/Contents/Info" CFBundleShortVersionString) ($(defaults read "$DEST/Contents/Info" CFBundleVersion))"
