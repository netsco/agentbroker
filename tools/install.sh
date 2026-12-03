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

LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
AUTOFILL_ID=app.agentbroker.AgentBroker.AutoFill
# Re-registering can reset whether AutoFill is switched on (System Settings › AutoFill &
# Passwords): remember it and switch it back on afterwards if it was.
AUTOFILL_WAS_ON=$(pluginkit -m -i $AUTOFILL_ID 2>/dev/null | grep -c '^+')
# Replace the installed copy. If macOS won't let this process write inside the existing bundle
# (App Management protection), move it aside and install fresh; the old copy is deleted, never
# left in the Bin where it would stay registered as a second AgentBroker.
if ! ditto "$APP" "$DEST" 2>/dev/null; then
  OLD="$DEST.old-$$"
  mv "$DEST" "$OLD" && ditto "$APP" "$DEST" || { echo "Couldn't install into $DEST." >&2; exit 3; }
  $LSREG -u "$OLD"; rm -rf "$OLD"
fi
$LSREG -f "$DEST"
pluginkit -a "$DEST/Contents/PlugIns/AgentBrokerAutoFill.appex"
# Only the installed copy stays registered: Xcode registers every build it makes (Debug,
# Release, the archive, the export), and a second AutoFill extension can be picked instead.
$LSREG -dump 2>/dev/null | sed -nE 's/^path: +(.*AgentBroker[^/]*\.app) \(0x[0-9a-f]+\)$/\1/p' | sort -u | while read -r p; do
  [[ "$p" == "$DEST" ]] && continue
  [[ -d "$p/Contents/PlugIns/AgentBrokerAutoFill.appex" ]] && pluginkit -r "$p/Contents/PlugIns/AgentBrokerAutoFill.appex" 2>/dev/null || true
  $LSREG -u "$p" 2>/dev/null || true
done
(( AUTOFILL_WAS_ON > 0 )) && pluginkit -e use -i $AUTOFILL_ID
open "$DEST"
echo "Installed $(defaults read "$DEST/Contents/Info" CFBundleShortVersionString) ($(defaults read "$DEST/Contents/Info" CFBundleVersion))"
