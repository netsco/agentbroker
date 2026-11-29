#!/bin/sh
# Usage: tools/set-team.sh TEAMID   — enables signed builds (AutoFill, Touch ID unlock).
set -e
TEAM="$1"
[ ${#TEAM} -eq 10 ] || { echo "usage: $0 <10-character Team ID>"; exit 1; }
cd "$(dirname "$0")/../App"
sed -i '' "s/DEVELOPMENT_TEAM: \".*\"/DEVELOPMENT_TEAM: \"$TEAM\"/" project.yml
sed -i '' 's#Resources/PasswordSafe.entitlements #Resources/PasswordSafe-signed.entitlements #' project.yml
sed -i '' 's#AutoFill/AutoFill-unsigned.entitlements #AutoFill/AutoFill.entitlements #' project.yml
sed -i '' 's/CODE_SIGN_IDENTITY: "-"/CODE_SIGN_IDENTITY: "Apple Development"/' project.yml
xcodegen generate
echo "Team $TEAM set. Build with: xcodebuild -project App/PasswordSafe.xcodeproj -scheme PasswordSafe -allowProvisioningUpdates build"
