#!/bin/zsh
# Usage: tools/shots/run.sh light|dark — one mode. Use tools/screenshots.sh, which protects your prefs.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
pgrep -f 'AgentBroker.app/Contents/MacOS/AgentBroker' >/dev/null && { echo 'AgentBroker is running; quit it first'; exit 1; }
MODE=$1; DM=$([ "$MODE" = light ] && echo 1 || echo 2)
OUT=$ROOT/docs/screenshots/$MODE; mkdir -p $OUT
source $ROOT/tools/shots/ui.sh
W='Demo – 9 entries'
FRAME=$ROOT/.scratch/shots-frame
swiftc -O $ROOT/tools/shots/frame.swift -o $FRAME || exit 1
cap() { swift $ROOT/tools/winshot.swift AgentBroker "$OUT/$1.png" ${2:-} && "$FRAME" "$OUT/$1.png"; }   # framed: edge and shadow
d() { osascript -e "delay $1"; }
raise() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\" to perform action \"AXRaise\" of window \"$1\"" >/dev/null 2>&1; }
closew() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\" to click button 1 of window \"$1\"" >/dev/null 2>&1; }
# Keystrokes only ever go to AgentBroker: if any other app is in front (a browser, the terminal,
# an AutoFill prompt from elsewhere), the run stops instead of typing into it.
send() {
  osascript -e 'tell application "AgentBroker" to activate' >/dev/null; d 0.3
  local front=$(osascript -e 'tell application "System Events" to get name of first process whose frontmost is true')
  [[ "$front" == "AgentBroker" ]] || { echo "Stopped: $front was in front, not AgentBroker; nothing was typed." >&2; exit 3; }
  local a=(); for c in "$@"; do a+=(-e "tell application \"System Events\" to $c"); done
  osascript "${a[@]}"
}
esc() { send 'key code 53'; }

ORIG=$(defaults read app.agentbroker.AgentBroker DisplayMode 2>/dev/null || echo 0)
defaults write app.agentbroker.AgentBroker DisplayMode -int $DM
defaults write app.agentbroker.AgentBroker DatabaseColours -dict-add "/Users/Shared/AgentBroker Demo/Demo.psafe3" blue "/Users/Shared/AgentBroker Demo/Work.psafe3" green
defaults write app.agentbroker.AgentBroker DatabaseNames -dict-add "/Users/Shared/AgentBroker Demo/Demo.psafe3" Demo "/Users/Shared/AgentBroker Demo/Work.psafe3" Work
defaults write app.agentbroker.AgentBroker "NSSplitView Subview Frames AgentBrokerSplit" -array "0.000000, 0.000000, 640.000000, 678.000000, NO, NO" "641.000000, 0.000000, 479.000000, 678.000000, NO, NO"
open -a /Applications/AgentBroker.app --args --allow-screen-capture --temporary-access-log /Users/Shared/AgentBroker\ Demo/Demo.psafe3
d 3; osascript -e 'tell application "AgentBroker" to activate'; d 0.5
cap 01-unlock any
esc; d 1.2; cap 00-start any
open -a /Applications/AgentBroker.app /Users/Shared/AgentBroker\ Demo/Demo.psafe3; d 2; osascript -e 'tell application "AgentBroker" to activate'; d 0.4
send 'keystroke "shots-demo-2026"' 'key code 36'; d 2
osascript -e "tell application \"System Events\" to tell process \"AgentBroker\" to set position of window \"$W\" to {80, 60}" -e "tell application \"System Events\" to tell process \"AgentBroker\" to set size of window \"$W\" to {1120, 700}"
open -a /Applications/AgentBroker.app "/Users/Shared/AgentBroker Demo/Work.psafe3"; d 2
send 'keystroke "shots-demo-2026"' 'key code 36'; d 2
raise "$W"; d 0.5
menu View "Expand All" >/dev/null; pick Monzo >/dev/null; d 0.8
cap 02-main
press "Show password" >/dev/null; press "Show code" >/dev/null; press "Show notes" >/dev/null; d 0.5
cap 03-details-revealed
menu Edit "Edit Entry…" >/dev/null; d 1; cap 04-editor-basic
tap Additional >/dev/null; d 0.5; cap 05-editor-additional
tap "Dates and Times" >/dev/null; d 0.5; cap 06-editor-dates
tap "Password Policy" >/dev/null; d 0.5; cap 07-editor-policy
esc; d 0.6
pick Cloudflare >/dev/null; d 0.6; cap 19-token-source-details
menu Edit "Edit Entry…" >/dev/null; d 1; tap "Custom Fields" >/dev/null; d 0.6; cap 13-token-source-editor; esc; d 0.6
menu AgentBroker "Options…" >/dev/null; d 1.2; tap Display >/dev/null; d 0.5; cap 08-options-display
tap Security >/dev/null; d 0.5; cap 09-options-security
tap Shortcuts >/dev/null; d 0.5; cap 10-options-shortcuts
tap System >/dev/null; d 0.5; cap 20-options-system
closew Options; d 0.5
raise "$W"; menu Manage "Quick Find…" >/dev/null; d 0.8; send 'keystroke "m"'; d 0.6; cap 11-quick-find any; esc; d 0.5
menu Manage "AI Agents…" >/dev/null; d 1.5; tap Access >/dev/null; d 1.5; cap 12-ai-agents-access
closew "AI Agents"; d 0.4; raise "$W"; menu Manage "New Proxy Entry…" >/dev/null; d 1.5; cap 21-proxy-entry; esc; d 0.8
menu Manage "AI Agents…" >/dev/null; d 1.2
tap "Coding Agents" >/dev/null; d 0.8; cap 14-ai-agents-coding; closew "AI Agents"; d 0.4
( cd "$TMPDIR" && /Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli --db Demo exec --reason "Deploy the website and update its DNS record" --token CLOUDFLARE_API_TOKEN=Cloudflare --perm "DNS Write" --ttl 10 --env SMTP_PASSWORD=Gmail -- ./deploy.sh >/dev/null 2>&1 & )
d 2.5; cap 15-agent-request any; raise "AI Agent Request"; esc; d 1
menu Manage "Access Log…" >/dev/null; d 1
osascript -e 'tell application "System Events" to tell process "AgentBroker" to set size of window "Access Log" to {1100, 420}' -e 'tell application "System Events" to tell process "AgentBroker"
  set ec to entire contents of window "Access Log"
  repeat with b in ec
    try
      if role of b is "AXTextField" then
        set value of b to "Demo"
        exit repeat
      end if
    end try
  end repeat
end tell' >/dev/null; d 0.6; cap 16-access-log; closew "Access Log"; d 0.4
menu Manage "Browser Extension…" >/dev/null; d 1; cap 17-browser-extension; closew "Browser Extension"; d 0.4
menu Manage "Generate Password…" >/dev/null; d 1; raise "Generate Password"; send 'key code 36'; d 0.5; cap 18-generator any; closew "Generate Password"; d 0.4
for i in 1 2 3; do esc; d 0.4; done
osascript -e 'tell application "AgentBroker" to quit'; d 2
pgrep -f 'AgentBroker.app/Contents/MacOS/AgentBroker' >/dev/null && echo 'WARNING: AgentBroker did not quit'
defaults write app.agentbroker.AgentBroker DisplayMode -int $ORIG
echo "done $MODE: $(ls $OUT | wc -l | tr -d ' ') files"
