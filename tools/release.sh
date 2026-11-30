#!/bin/zsh
# Builds a Developer ID–signed, notarised AgentBroker.app and zips it for a GitHub release.
# Usage: tools/release.sh [--force] TEAMID [NOTARY_PROFILE]
#   Refuses to run unless the tree is clean, the core tests and pref check pass, and CI is
#   green for HEAD on GitHub. --force skips only the CI check (e.g. no macOS runner free).
#   One-off setup of the notarisation profile (asks for an app-specific password from
#   appleid.apple.com):  xcrun notarytool store-credentials agentbroker-notary --apple-id YOU --team-id TEAMID
set -euo pipefail
FORCE=0; [[ "${1:-}" == --force ]] && { FORCE=1; shift; }
TEAM="${1:?usage: tools/release.sh TEAMID [NOTARY_PROFILE]}"
PROFILE="${2:-agentbroker-notary}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/App/build-dist"
VERSION=$(grep -m1 'MARKETING_VERSION' "$ROOT/App/project.yml" | sed -E 's/.*"([^"]+)".*/\1/')

# Preflight: never ship an untested commit.
cd "$ROOT"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "Uncommitted changes; commit first." >&2; exit 1; }
git fetch -q origin
[[ "$(git rev-parse HEAD)" == "$(git rev-parse @{u})" ]] || { echo "HEAD isn't pushed (or is behind); push first." >&2; exit 1; }
swift test -q
python3 tools/check-prefs.py
CI=$(gh run list --commit "$(git rev-parse HEAD)" --workflow tests.yml --json status,conclusion -q '.[0] | "\(.status) \(.conclusion)"' 2>/dev/null || true)
if [[ "$CI" != "completed success" ]]; then
  if (( FORCE )); then echo "CI for HEAD is '${CI:-missing}'; continuing because of --force." >&2
  else echo "CI for HEAD is '${CI:-missing}', not green. Wait for it, or pass --force if the runner is unavailable." >&2; exit 1; fi
fi

rm -rf "$OUT"; mkdir -p "$OUT"
cd "$ROOT/App"
xcodegen generate -q
xcodebuild -project AgentBroker.xcodeproj -scheme AgentBroker -configuration Release \
  -archivePath "$OUT/AgentBroker.xcarchive" DEVELOPMENT_TEAM="$TEAM" \
  -allowProvisioningUpdates archive -quiet
cat > "$OUT/export.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>method</key><string>developer-id</string>
  <key>signingStyle</key><string>automatic</string>
  <key>teamID</key><string>$TEAM</string>
</dict></plist>
PLIST
xcodebuild -exportArchive -archivePath "$OUT/AgentBroker.xcarchive" -exportOptionsPlist "$OUT/export.plist" \
  -exportPath "$OUT/export" -allowProvisioningUpdates -quiet
APP="$OUT/export/AgentBroker.app"
codesign --verify --deep --strict "$APP"
ditto -c -k --keepParent "$APP" "$OUT/notarise.zip"
xcrun notarytool submit "$OUT/notarise.zip" --keychain-profile "$PROFILE" --wait
xcrun stapler staple "$APP"
spctl --assess --type execute -v "$APP"
ZIP="$OUT/AgentBroker-$VERSION.zip"
ditto -c -k --keepParent "$APP" "$ZIP"
shasum -a 256 "$ZIP" | tee "$ZIP.sha256"
echo "Release zip: $ZIP"
