"""Compare selftest/input.json with a pwsoracle dump, field by field.

Usage: python3 -I compare.py input.json dump.json
Prints every difference, classified as EXPECTED (documented upstream
behaviour) or UNEXPECTED. Exit status 1 if any UNEXPECTED difference.
"""
import json, sys

inp = json.load(open(sys.argv[1], encoding="utf-8"))
out = json.load(open(sys.argv[2], encoding="utf-8"))

DEFAULTS = {"ctime": 0, "pmtime": 0, "atime": 0, "xtime": 0, "rmtime": 0,
            "xtimeInt": 0, "protected": False, "dca": -1, "shiftDca": -1,
            "twoFactorKey": "", "totpLength": 6, "totpTimeStep": 30,
            "totpStartTime": 0, "unknownFieldCount": 0}
unexpected = 0

def report(kind, where, field, want, got):
    global unexpected
    if kind == "UNEXPECTED":
        unexpected += 1
    print(f"{kind:10} {where}: {field}: input={want!r} dump={got!r}")

if out.get("status") != 0:
    print("dump status", out.get("status"), out.get("statusName")); sys.exit(1)

h_in, h_out = inp.get("header", {}), out["header"]
for k in ("dbName", "dbDescription", "emptyGroups"):
    if h_in.get(k, [] if k == "emptyGroups" else "") != h_out[k]:
        report("UNEXPECTED", "header", k, h_in.get(k), h_out[k])

by_uuid = {e["uuid"]: e for e in out["entries"]}
if len(out["entries"]) != len(inp["entries"]):
    report("UNEXPECTED", "entries", "count", len(inp["entries"]), len(out["entries"]))

base_of = {e["baseUUID"]: e["entryType"] for e in inp["entries"] if "baseUUID" in e}
for e in inp["entries"]:
    if "uuid" in e:
        got = by_uuid.get(e["uuid"])
    else:
        cands = [x for x in out["entries"] if x["title"] == e["title"]]
        got = cands[0] if len(cands) == 1 else None
        if got:
            report("EXPECTED", e["title"], "uuid", None, got["uuid"] + " (generated)")
    where = e.get("title", e.get("uuid"))
    if got is None:
        report("UNEXPECTED", where, "entry", "present", "missing"); continue
    want_type = e.get("entryType", "normal")
    if want_type == "normal" and e.get("uuid") in base_of:
        want_type = base_of[e["uuid"]] + "base"
    if got["entryType"] != want_type:
        report("UNEXPECTED", where, "entryType", want_type, got["entryType"])
    for k, v in got.items():
        if k in ("uuid", "entryType"):
            continue
        if k == "baseUUID":
            if e.get("baseUUID") != v:
                report("UNEXPECTED", where, k, e.get("baseUUID"), v)
            continue
        want = e.get(k, DEFAULTS.get(k, ""))
        if want == v:
            continue
        if k == "password" and want_type in ("alias", "shortcut"):
            report("EXPECTED", where, k, want, v)  # core substitutes [Alias]/[Shortcut]
        else:
            report("UNEXPECTED", where, k, want, v)

print("unexpected differences:", unexpected)
sys.exit(1 if unexpected else 0)
