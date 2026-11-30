#!/bin/zsh
# helpers for driving AgentBroker while taking screenshots
menu() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\" to click menu item \"$2\" of menu 1 of menu bar item \"$1\" of menu bar 1"; }
shot() { swift $ROOT/tools/winshot.swift "AgentBroker" "$ROOT/.scratch/$1.png" ${2:-}; sips -Z 1000 "$ROOT/.scratch/$1.png" --out $ROOT/.scratch/view.png >/dev/null; }
pick() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\"
  set o to outline 1 of scroll area 1 of splitter group 1 of window 1
  repeat with r in rows of o
    try
      if value of text field 1 of UI element 1 of r is \"$1\" then
        set selected of r to true
        return \"ok\"
      end if
    end try
  end repeat
  return \"not found\"
end tell"; }
# press a button by its help text, in window N (default 1)
press() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\"
  set ec to entire contents of window ${2:-1}
  repeat with b in ec
    try
      if role of b is \"AXButton\" and ((help of b) as text) is \"$1\" then
        perform action \"AXPress\" of b
        return \"ok\"
      end if
    end try
  end repeat
  return \"not found\"
end tell"; }
# press a radio button / tab / button by its title (name or description) in window N
tap() { osascript -e "tell application \"System Events\" to tell process \"AgentBroker\"
  set ec to entire contents of window ${2:-1}
  repeat with b in ec
    try
      set r to role of b
      if r is in {\"AXRadioButton\", \"AXButton\", \"AXTab\", \"AXCheckBox\"} then
        set t to \"\"
        try
          set t to (name of b) as text
        end try
        if t is \"missing value\" or t is \"\" then set t to (description of b) as text
        if t is \"$1\" then
          perform action \"AXPress\" of b
          return \"ok\"
        end if
      end if
    end try
  end repeat
  return \"not found\"
end tell"; }
