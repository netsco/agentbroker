#!/bin/zsh
# Builds a Developer ID–signed, notarised AgentBroker.app and zips it for a GitHub release.
# Usage: tools/release.sh TEAMID [NOTARY_PROFILE]
#   One-off setup of the notarisation profile (asks for an app-specific password from
#   appleid.apple.com):  xcrun notarytool store-credentials agentbroker-notary --apple-id YOU --team-id TEAMID
set -euo pipefail
TEAM="${1:?usage: tools/release.sh TEAMID [NOTARY_PROFILE]}"
PROFILE="${2:-agentbroker-notary}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/App/build-dist"
VERSION=$(grep -m1 'MARKETING_VERSION' "$ROOT/App/project.yml" | sed -E 's/.*"([^"]+)".*/\1/')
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
