#!/usr/bin/env python3
"""Every int and string pref the app indexes into PrefTables must exist there.

OptionsModel.intKeys / stringKeys and intRange("…") go through PrefTables.intIndex /
stringIndex, which force-unwrap: a missing key crashes Options when it opens.
App-only bools are fine (boolIsDB falls back), so they aren't checked.
"""
import re, sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
prefs = (root / "Sources/AgentBrokerCore/Model/Preferences.swift").read_text()
options = (root / "App/Sources/Features/Options.swift").read_text()
app = "\n".join(p.read_text() for p in (root / "App/Sources").rglob("*.swift"))

def table(name):
    m = re.search(rf"static let {name}: \[\w+\] = \[(.*?)\n    \]", prefs, re.S)
    return set(re.findall(r'name: "([^"]+)"', m.group(1)))

def keys(name):
    m = re.search(rf"static let {name} = \[(.*?)\]", options, re.S)
    return set(re.findall(r'"([^"]+)"', m.group(1)))

ints, strings = table("ints"), table("strings")
need_int = keys("intKeys") | set(re.findall(r'intRange\("([^"]+)"\)', app))
need_str = keys("stringKeys")
missing = sorted(need_int - ints) + sorted(need_str - strings)
for k in sorted(need_int - ints): print(f"int pref {k!r} is used by Options but missing from PrefTables.ints")
for k in sorted(need_str - strings): print(f"string pref {k!r} is used by Options but missing from PrefTables.strings")
if missing: sys.exit(1)
print(f"prefs ok: {len(need_int)} int, {len(need_str)} string keys")
