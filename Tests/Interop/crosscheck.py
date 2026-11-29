#!/usr/bin/env python3
"""Cross-checks the Swift core against the upstream C++ core (Oracle/bin/pwsoracle).

Usage: Tests/Interop/crosscheck.py   (from the repo root, after `swift build` and `make -C Oracle`)
"""
import json, os, subprocess, sys, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ORACLE = os.path.join(ROOT, "Oracle", "bin", "pwsoracle")
# PWSAFE_SWIFT overrides the CLI path (e.g. a build in another --scratch-path).
SWIFT = os.environ.get("PWSAFE_SWIFT") or os.path.join(ROOT, ".build", "debug", "pwsafe-swift")
INPUTS = [os.path.join(ROOT, "Oracle", "selftest", "input.json"),
          os.path.join(ROOT, "Tests", "Interop", "edge.json")]
PASS = "Cr0ss-check ✓ passphrase"
SAVE_META = {"whatLastSaved", "whenLastSaved", "lastSavedBy", "lastSavedOn", "hashIterations"}

failures = []

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr

def dump(tool, path, pw=PASS):
    rc, out, err = run([tool, "dump", path, pw])
    try:
        return json.loads(out)
    except Exception:
        return {"status": "unparseable", "rc": rc, "stdout": out[:300], "stderr": err[:300]}

def strip_meta(d):
    d = json.loads(json.dumps(d))
    for k in SAVE_META:
        d.get("header", {}).pop(k, None)
    return d

def check(name, a, b):
    if a == b:
        print(f"  ok   {name}")
        return
    failures.append(name)
    print(f"  FAIL {name}")
    ea, eb = a.get("entries", []), b.get("entries", [])
    for k in sorted(set(a.get("header", {})) | set(b.get("header", {}))):
        va, vb = a.get("header", {}).get(k), b.get("header", {}).get(k)
        if va != vb: print(f"       header.{k}: {va!r} != {vb!r}")
    for x, y in zip(ea, eb):
        for k in sorted(set(x) | set(y)):
            if x.get(k) != y.get(k): print(f"       [{x.get('title')}] {k}: {x.get(k)!r} != {y.get(k)!r}")
    if len(ea) != len(eb): print(f"       entry count {len(ea)} != {len(eb)}")
    for k in ("status", "statusName"):
        if a.get(k) != b.get(k): print(f"       {k}: {a.get(k)!r} != {b.get(k)!r}")

# ---------------------------------------------------------------------------
# Import / export (Sources/PasswordSafeCore/ImportExport) against the upstream
# core's CoreImpExp.cpp, through pwsoracle's exporttext/exportxml/importtext/
# importxml/importkpcsv/importkptxt. The Swift side is Tests/Interop/impexp-tool,
# compiled here with swiftc together with the core sources.

import re, time  # import/export section only
STAMP = re.compile(r"Imported \d{4}/\d\d/\d\d \d\d:\d\d:\d\d")  # renamed policies carry the import time
UPSTREAM_TESTDATA = os.path.join(ROOT, "upstream", "pwsafe", "src", "test", "data")
XSD = os.path.join(ROOT, "upstream", "pwsafe", "xml", "pwsafe.xsd")
NOW_FIELDS = {"pmtime", "atime", "xtime"}   # set from the clock by "change passwords only"

def ok_or_fail(name, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    if not ok:
        failures.append(name)
        if detail: print("       " + detail.replace("\n", "\n       "))

def normalise_db(d, now_tolerant=False):
    """Oracle dump -> {(group, title, user): entry} with UUIDs replaced by the base's key."""
    ents = d.get("entries", [])
    by_uuid = {e["uuid"]: (e["group"], e["title"], e["user"]) for e in ents}
    out = {}
    for e in ents:
        e = dict(e)
        e.pop("uuid", None)
        if "baseUUID" in e: e["baseUUID"] = by_uuid.get(e["baseUUID"], "?")
        if now_tolerant:
            for k in NOW_FIELDS: e[k] = "now" if e.get(k, 0) > time.time() - 600 else e.get(k)
        e["policyName"] = STAMP.sub("Imported <stamp>", e.get("policyName", ""))
        out[(e["group"], e["title"], e["user"])] = e
    return {"emptyGroups": d.get("header", {}).get("emptyGroups"), "entries": out}

def diff_db(a, b, expected=None):
    """Differences, except those `expected(cpp_entry, field, cpp_value, swift_value)` accepts (printed as EXPECTED)."""
    lines = []
    if a["emptyGroups"] != b["emptyGroups"]: lines.append(f"emptyGroups {a['emptyGroups']!r} != {b['emptyGroups']!r}")
    for k in sorted(set(a["entries"]) | set(b["entries"])):
        x, y = a["entries"].get(k), b["entries"].get(k)
        if x is None or y is None: lines.append(f"{k}: only in {'Swift' if x is None else 'C++'}"); continue
        for f in sorted(set(x) | set(y)):
            if x.get(f) == y.get(f): continue
            if expected and expected(x, f, x.get(f), y.get(f)):
                print(f"       EXPECTED {k[1]!r} {f}: C++ {x.get(f)!r} Swift {y.get(f)!r}")
                continue
            lines.append(f"{k[1]!r} {f}: C++ {x.get(f)!r} Swift {y.get(f)!r}")
    return "\n".join(lines[:25])

# Deliberate differences from upstream (see the import/export notes in docs):
# - "change passwords only" leaves aliases and shortcuts alone; upstream adds
#   "[Alias]"/"[Shortcut]" to their history and stamps the password time.
def pwonly_expected(x, f, cv, sv):
    return x.get("entryType") in ("alias", "shortcut") and f in ("pwHistory", "pmtime")
# - KeePass CSV "\r" and "\n" escapes decode to CR/LF; upstream's
#   ProcessKeePassCSVLine looks one character too far and keeps the letters.
def kpcsv_expected(x, f, cv, sv):
    return f == "notes" and cv.replace("rn", "") == sv.replace("\r\n", "")

def impexp_checks(tmp):
    print("import/export")
    tool = os.path.join(tmp, "impexp-tool")
    srcs = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(ROOT, "Sources", "PasswordSafeCore")) for f in fs if f.endswith(".swift")]
    rc, out, err = run(["swiftc", "-Onone", "-module-name", "impexptool", *srcs,
                        os.path.join(ROOT, "Tests", "Interop", "impexp-tool", "main.swift"), "-o", tool])
    if rc != 0:
        ok_or_fail("compile impexp-tool", False, err[-2000:]); return
    P = PASS
    def j(cmd):
        rc, out, err = run(cmd)
        try: return json.loads(out)
        except Exception: return {"rc": rc, "stdout": out[:500], "stderr": err[:500]}
    def odump(f): return normalise_db(dump(ORACLE, f))

    fixture = os.path.join(tmp, "ie-fixture.psafe3"); rc, _, err = run([tool, "mkfixture", fixture, P]); assert rc == 0, err
    selftest = os.path.join(tmp, "ie-selftest.psafe3"); rc, _, err = run([ORACLE, "create", selftest, P, INPUTS[0]]); assert rc == 0, err

    # 1. Exports: byte-identical apart from the export time stamp and the Database path.
    variants = [("all fields", []), ("delimiter ^", ["^"]),
                ("field subset", ["-", "02,03,04,06,05,0d,1b,21,22,23,24,10,18,0f,30"]),
                ("subset rule title contains 'e'", ["-", "all", "3", "15", "e"]),
                ("subset rule group begins 'A' (case sensitive)", ["-", "02,03,06,05", "2", "-11", "A"]),
                ("subset rule notes does not contain 'own'", ["-", "all", "5", "16", "own"])]
    swift_xml = {}
    for dbname, db in (("fixture", fixture), ("selftest", selftest)):
        for kind in ("text", "xml"):
            for vname, extra in variants:
                o, s = os.path.join(tmp, f"o.{kind}"), os.path.join(tmp, f"s.{kind}")
                jo = j([ORACLE, "export" + kind, db, P, o, *extra]); js = j([tool, "export" + kind, db, P, s, *extra])
                strip = lambda t: [l for l in t.splitlines() if not l.startswith(("ExportTimeStamp=", "Database="))]
                ob, sb = open(o, encoding="utf-8").read(), open(s, encoding="utf-8").read()
                same = strip(ob) == strip(sb) and jo.get("numExported") == js.get("numExported") and jo.get("report") == js.get("report")
                d = ""
                if not same:
                    import difflib
                    d = "\n".join(list(difflib.unified_diff(strip(ob), strip(sb), "C++", "Swift", lineterm=""))[:30])
                    if jo.get("report") != js.get("report"): d += f"\nreport C++ {jo.get('report')!r}\n      Swift {js.get('report')!r}"
                ok_or_fail(f"export {kind} {dbname}, {vname}: same as upstream", same, d)
                if kind == "xml" and vname == "all fields":
                    keep = os.path.join(tmp, f"swift-{dbname}.xml"); shutil.copy(s, keep); swift_xml[dbname] = keep
                    keepo = os.path.join(tmp, f"cpp-{dbname}.xml"); shutil.copy(o, keepo); swift_xml["cpp-" + dbname] = keepo
                    if shutil.which("xmllint"):
                        rc, _, err = run(["xmllint", "--noout", "--schema", XSD, s])
                        ok_or_fail(f"Swift XML export of {dbname} validates against pwsafe.xsd", rc == 0, err[-500:])

    # 2. XML import: the same file imported by upstream and by Swift gives the same database.
    def header_prefs_policies(f):
        """Header preferences (as a token set) and named policies, via the Swift CLI's rawdump."""
        rc, out, err = run([SWIFT, "rawdump", f, P])
        h = {t: bytes.fromhex(d).decode("utf-8", "replace") for t, d in json.loads(out)["header"]}
        import re
        toks = [m.group(0) for m in re.finditer(r"[BI] \d+ -?\d+|S \d+ (.).*?\1", h.get(0x02, ""), re.S)]
        return {"prefs": sorted(toks), "policies": STAMP.sub("Imported <stamp>", h.get(0x10, ""))}

    def cmp_import(name, cmd_args, kind, base="-", tolerant=False, counts=(), expected=None, header=False):
        a, b = os.path.join(tmp, "imp-c.psafe3"), os.path.join(tmp, "imp-s.psafe3")
        for f in (a, b):
            if os.path.exists(f): os.remove(f)
        jo = j([ORACLE, "import" + kind, a, P, *cmd_args, base] if base != "-" else [ORACLE, "import" + kind, a, P, *cmd_args])
        js = j([tool, "import" + kind, b, P, *cmd_args, base] if base != "-" else [tool, "import" + kind, b, P, *cmd_args])
        if not (os.path.exists(a) and os.path.exists(b)):
            ok_or_fail(name, False, f"C++ {jo}\nSwift {js}"); return
        d = diff_db(odump(a) if not tolerant else normalise_db(dump(ORACLE, a), True),
                    odump(b) if not tolerant else normalise_db(dump(ORACLE, b), True), expected)
        for k in counts:
            if jo.get(k) != js.get(k): d += f"\n{k}: C++ {jo.get(k)!r} Swift {js.get(k)!r}"
        if header:
            ha, hb = header_prefs_policies(a), header_prefs_policies(b)
            for k in ha:
                if ha[k] != hb[k]: d += f"\nheader {k}: C++ {ha[k]!r} Swift {hb[k]!r}"
        ok_or_fail(name, not d, d)

    def deviation(name, cmd_args, kind, base, why, swift_ok):
        """A case where Swift deliberately differs: show both, check Swift does what it should."""
        a, b = os.path.join(tmp, "dev-c.psafe3"), os.path.join(tmp, "dev-s.psafe3")
        for f in (a, b):
            if os.path.exists(f): os.remove(f)
        tail = [base] if base != "-" else []
        jo = j([ORACLE, "import" + kind, a, P, *cmd_args, *tail]); js = j([tool, "import" + kind, b, P, *cmd_args, *tail])
        da, db_ = normalise_db(dump(ORACLE, a), True), normalise_db(dump(ORACLE, b), True)
        print(f"       EXPECTED {why}: C++ imported {jo.get('numImported')} / skipped {jo.get('numSkipped')}, "
              f"Swift imported {js.get('numImported')} / skipped {js.get('numSkipped')}")
        for l in diff_db(da, db_).splitlines()[:6]: print("         " + l)
        ok_or_fail(name, swift_ok(js, db_), json.dumps(js)[:400])

    xml_counts = ("numImported", "numSkipped", "numRenamed", "numPWHErrors", "numNoPolicy", "numValidated",
                  "numRenamedPolicies", "numShortcutsRemoved", "numEmptyGroupsImported")
    for src in ("fixture", "selftest", "cpp-fixture", "cpp-selftest"):
        x = swift_xml[src]
        who = "upstream's" if src.startswith("cpp-") else "Swift's"
        cmp_import(f"import {who} XML of {src.replace('cpp-', '')} into an empty DB", [x], "xml", counts=xml_counts, header=True)
        cmp_import(f"import {who} XML of {src.replace('cpp-', '')} under group 'Imp.Sub'", [x, "Imp.Sub"], "xml", counts=xml_counts)
    cmp_import("import XML into the fixture (renames, duplicate UUIDs, policies, shortcuts)", [swift_xml["fixture"]], "xml",
               base=fixture, counts=xml_counts, header=True)
    cmp_import("import upstream's XML into the fixture", [swift_xml["cpp-fixture"]], "xml", base=fixture, counts=xml_counts, header=True)
    cmp_import("import XML into the selftest DB", [swift_xml["cpp-fixture"]], "xml", base=selftest, counts=xml_counts)
    import re
    def bump_xml(src, dst):
        t = open(src, encoding="utf-8").read()
        t = re.sub(r"<password><!\[CDATA\[(?!\[\[|\[~)(.*?)\]\]></password>", lambda m: f"<password><![CDATA[{m.group(1)}-new]]></password>", t)
        open(dst, "w", encoding="utf-8").write(t)
    def bump_text(src, dst):
        ls = open(src, encoding="utf-8").read().split("\n")
        out = [ls[0]]
        for l in ls[1:]:
            c = l.split("\t")
            if len(c) > 3 and not c[2].startswith(("[[", "[~")): c[2] += "-new"
            out.append("\t".join(c))
        open(dst, "w", encoding="utf-8").write("\n".join(out))
    for src in ("fixture", "cpp-fixture"):
        x = os.path.join(tmp, f"bumped-{src}.xml"); bump_xml(swift_xml[src], x)
        cmp_import(f"import XML ({src}), change passwords only", [x, "-", "1"], "xml", base=fixture, tolerant=True,
                   counts=("numImported", "numSkipped"), expected=pwonly_expected)
    cmp_import("import XML, change passwords only, unchanged passwords", [swift_xml["fixture"], "-", "1"], "xml", base=fixture,
               tolerant=True, counts=("numImported", "numSkipped"), expected=pwonly_expected)

    # 3. Text import of upstream's text export and of upstream's test files.
    for dbname, db in (("fixture", fixture), ("selftest", selftest)):
        t = os.path.join(tmp, f"cpp-{dbname}.txt"); run([ORACLE, "exporttext", db, P, t])
        cnt = ("numImported", "numSkipped", "numRenamed", "numPWHErrors", "numNoPolicy")
        cmp_import(f"import upstream's text export of {dbname}", [t], "text", counts=cnt)
        cmp_import(f"import upstream's text export of {dbname} under group 'G'", [t, "-", "-", "G"], "text", counts=cnt)
        cmp_import(f"import upstream's text export of {dbname} into itself (renames)", [t], "text", base=db, counts=cnt)
        tb = os.path.join(tmp, f"bumped-{dbname}.txt"); bump_text(t, tb)
        for f, what in ((t, "unchanged passwords"), (tb, "new passwords")):
            cmp_import(f"import text of {dbname}, change passwords only, {what}", [f, "-", "-", "-", "1"], "text", base=db,
                       tolerant=True, counts=("numImported", "numSkipped"), expected=pwonly_expected)
    for f, sep in (("import-text-unit-test1.txt", "\t"), ("import-text-unit-test2.csv", ","), ("import-text-unit-test3.csv", ","),
                   ("import-text-unit-test4.csv", ","), ("import-text-unit-test5.csv", ",")):
        p = os.path.join(UPSTREAM_TESTDATA, f)
        if os.path.exists(p): cmp_import(f"import upstream test file {f}", [p, sep], "text", counts=("numImported", "numSkipped"))

    # Deliberate fixes to upstream's text import, shown against upstream.
    nn = os.path.join(tmp, "no-notes.txt")
    open(nn, "w", encoding="utf-8").write("Group/Title\tUsername\tPassword\nG.T1\tu\tp1\nT2\tv\tp2\n")
    deviation("text import without a Notes column imports every line", [nn], "text", "-",
              "upstream's columns[NOTES] lookup adds a phantom column, so every line looks short",
              lambda js, d: js.get("numImported") == 2 and ("G", "T1", "u") in d["entries"] and ("", "T2", "v") in d["entries"])
    pw = os.path.join(tmp, "pw-separate.csv")
    open(pw, "w", encoding="utf-8").write("Group,Title,Username,Password\n2FA,TOTP RFC 6238,totp,changed\n")
    deviation("change passwords only with separate Group and Title columns", [pw, ","] + ["-", "-", "1"], "text", selftest,
              "upstream stores the Title column in the group, so finds no title",
              lambda js, d: js.get("numImported") == 1 and d["entries"][("2FA", "TOTP RFC 6238", "totp")]["password"] == "changed")
    gc = os.path.join(tmp, "group-column.csv")
    open(gc, "w", encoding="utf-8").write('Group,Title,Username,Password,Notes\nWork,T,u,p,"n"\n,Top,v,q,""\n')
    deviation("import under group applies to a separate Group column", [gc, ",", "-", "Imp"], "text", "-",
              "upstream ignores the group when the file has a Group column",
              lambda js, d: ("Imp.Work", "T", "u") in d["entries"] and ("Imp", "Top", "v") in d["entries"])

    # 4. KeePass V1 CSV and TXT.
    csv = os.path.join(tmp, "kp.csv"); txt = os.path.join(tmp, "kp.txt")
    open(csv, "w", encoding="utf-8").write(
        '﻿"Password Groups","Group Tree","Account","Login Name","Password","Web Site","Comments","UUID","Icon","Creation Time","Last Access","Last Modification","Expires","Attachment Description","Attachment"\n'
        '"Internet","General\\\\Web.Stuff","Mail.box","bob","s3cr\\"et","https://mail.example","line one\\r\\nline two","0102030405060708090a0b0c0d0e0f10","0","2020-01-02 03:04:05","2021-02-03 04:05:06","2022-03-04 05:06:07","2999-12-28 23:59:59","",""\n'
        '"Internet","","Mail.box","bob","dup","","","0102030405060708090a0b0c0d0e0f10","0","","","","","",""\n'
        '"","","Wiki","","","","","","","","","","","",""\n'
        '"Bank","","Card","","1234","","","","","2020-01-02 03:04:05","","","","",""\n')
    open(txt, "w", encoding="utf-8").write(
        "﻿[Mail.box]\nGroup: Internet\nGroup Tree: General\\Web.Stuff\nUser Name: bob\nURL: https://mail.example\n"
        "Password: s3cret\nNotes: line one\\r\\nline two\nUUID: 0102030405060708090a0b0c0d0e0f10\nIcon: 0\n"
        "Creation Time: 2020-01-02 03:04:05\nLast Access: 2021-02-03 04:05:06\nLast Modification: 2022-03-04 05:06:07\n"
        "Expires: 2999-12-28 23:59:59\nAttachment Description: \nAttachment: \n\n"
        "[Mail.box]\nGroup: Internet\nGroup Tree: General\\Web.Stuff\nUser Name: bob\nPassword: dup\n"
        "UUID: 0102030405060708090a0b0c0d0e0f10\n\n[No password]\nUser Name: x\n\n")
    cmp_import("import KeePass V1 CSV", [csv], "kpcsv", counts=("numImported", "numSkipped", "numRenamed"), expected=kpcsv_expected)
    cmp_import("import KeePass V1 TXT", [txt], "kptxt", counts=("numImported", "numSkipped", "numRenamed"))
    cmp_import("import KeePass V1 CSV into a DB that has them", [csv], "kpcsv", base=selftest,
               counts=("numImported", "numSkipped", "numRenamed"), expected=kpcsv_expected)

# ---------------------------------------------------------------------------
# YubiKey (Sources/PasswordSafeCore/Yubi) against upstream's derivation:
# pwsoracle --yubi-secret builds the challenge with a copy of upstream's
# YubiMixin code and mocks only the key's HMAC-SHA1. The Swift side,
# Tests/Interop/yubi-tool, runs the full HID protocol against VirtualYubiKey.

YUBI_SECRET = "0102030405060708090a0b0c0d0e0f1011121314"
OTHER_SECRET = "f0e0d0c0b0a090807060504030201000ffeeddcc"

def yubi_checks(tmp):
    print("yubikey")
    tool = os.path.join(tmp, "yubi-tool")
    srcs = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(ROOT, "Sources", "PasswordSafeCore")) for f in fs if f.endswith(".swift")]
    rc, out, err = run(["swiftc", "-Onone", "-module-name", "yubitool", *srcs,
                        os.path.join(ROOT, "Tests", "Interop", "yubi-tool", "main.swift"), "-o", tool])
    if rc != 0:
        ok_or_fail("compile yubi-tool", False, err[-2000:]); return
    # BMP passwords only: outside the BMP upstream's wx (Unix) build sends the
    # low 16 bits of each code point, Windows a surrogate pair; Swift follows Windows.
    pws = ["", "abc", PASS, "é" * 3, "x" * 31, "x" * 32, "x" * 33, "ab" * 40, "y" * 128, "z" * 130, "Ωmega ✓ " * 20]
    bad = []
    for pw in pws:
        c = json.loads(run([ORACLE, "yubipass", pw, "--yubi-secret", YUBI_SECRET])[1])
        sw = json.loads(run([tool, "passkey", pw, YUBI_SECRET])[1])
        if c != sw: bad.append(f"{pw[:20]!r}… len {len(pw)}: C++ {c} Swift {sw}")
    ok_or_fail(f"passkey (challenge and response) agrees for {len(pws)} passwords incl. empty, 32/33/128/130 chars", not bad, "\n".join(bad))

    titles = ["one", "two ✓", "three"]
    for pw, label in ((PASS, "two-factor"), ("", "YubiKey only (empty password)")):
        # C++ -> Swift
        f = os.path.join(tmp, "yubi-cpp.psafe3")
        if os.path.exists(f): os.remove(f)
        inp = os.path.join(tmp, "yubi.json")
        json.dump({"header": {"dbName": "yubi"}, "entries": [{"title": t, "password": "pw-" + t} for t in titles]}, open(inp, "w"))
        rc, out, err = run([ORACLE, "create", f, pw, inp, "--yubi-secret", YUBI_SECRET]); assert rc == 0, (out, err)
        d = json.loads(run([tool, "dump", f, pw, YUBI_SECRET])[1])
        ok_or_fail(f"{label}: C++-created YubiKey DB opens in Swift with the software key",
                   d.get("status") == 0 and d.get("titles") == sorted(titles) and d.get("yubiSK") == YUBI_SECRET, str(d))
        d = json.loads(run([tool, "dump", f, pw, OTHER_SECRET])[1])
        ok_or_fail(f"{label}: Swift rejects it with a different key", d.get("statusName") == "WRONG_PASSWORD", str(d))
        d = dump(SWIFT, f, pw)
        ok_or_fail(f"{label}: and without the key", d.get("statusName") == "WRONG_PASSWORD", str(d)[:200])
        # Swift -> C++
        g = os.path.join(tmp, "yubi-swift.psafe3")
        rc, out, err = run([tool, "create", g, pw, YUBI_SECRET, *titles]); assert rc == 0, (out, err)
        rc, out, err = run([ORACLE, "dump", g, pw, "--yubi-secret", YUBI_SECRET])
        d = json.loads(out)
        ok_or_fail(f"{label}: Swift-created YubiKey DB opens in C++ with the software key",
                   d.get("statusName") == "SUCCESS" and sorted(e["title"] for e in d["entries"]) == sorted(titles)
                   and sorted(e["password"] for e in d["entries"]) == sorted("pw-" + t for t in titles)
                   and d["header"].get("yubiSK") == YUBI_SECRET, out[:300])
        d = json.loads(run([ORACLE, "dump", g, pw, "--yubi-secret", OTHER_SECRET])[1])
        ok_or_fail(f"{label}: C++ rejects it with a different key", d.get("statusName") == "WRONG_PASSWORD", str(d)[:200])
        # Upstream resave keeps HDR_YUBI_SK
        rc, out, err = run([ORACLE, "resave", g, pw, "--yubi-secret", YUBI_SECRET]); assert rc == 0, (out, err)
        d = json.loads(run([tool, "dump", g, pw, YUBI_SECRET])[1])
        ok_or_fail(f"{label}: upstream resave keeps the YubiKey secret", d.get("yubiSK") == YUBI_SECRET, str(d))

# ---------------------------------------------------------------------------
# V4 (experimental upstream format) and V1/V2 export, against the upstream
# core's PWSfileV4 / PWSfileV1V2 through pwsoracle create --v4 / dump /
# resave / exportv12. V4 files are named .psafe4: upstream picks the format
# by suffix first, so a wrong passphrase is reported as such.

def with_attachments(inp, out):
    """The input JSON plus V4 attachments on two entries (15 bytes and 4097 bytes)."""
    d = json.load(open(inp))
    ents = [e for e in d.get("entries", []) if e.get("entryType") not in ("alias", "shortcut")]
    if ents:
        ents[0]["attachment"] = {"uuid": "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0", "title": "Scan ✓", "mediaType": "image/jpeg",
                                 "fileName": "scan.jpg", "filePath": "/Users/x/Pictures/", "ctime": 1700000001,
                                 "fileCTime": 1600000002, "fileMTime": 1600000003, "fileATime": 1600000004, "contentLength": 4097}
    if len(ents) > 1:
        ents[1]["attachment"] = {"uuid": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1", "mediaType": "text/plain", "contentText": "0123456789abcde"}
    json.dump(d, open(out, "w"), ensure_ascii=False)
    return out

def v4_checks(tmp):
    print("V4 format")
    inputs = [i for i in INPUTS if os.path.exists(i)]
    inputs.append(with_attachments(inputs[0], os.path.join(tmp, "with-attachments.json")))
    for inp in inputs:
        print(f" {os.path.basename(inp)}")
        a = os.path.join(tmp, "oracle.psafe4"); b = os.path.join(tmp, "swift.psafe4")
        for f in (a, b):
            if os.path.exists(f): os.remove(f)
        rc, out, err = run([ORACLE, "create", a, PASS, inp, "--v4"]); assert rc == 0, (out, err)
        rc, out, err = run([SWIFT, "create", b, PASS, inp, "--v4"]); assert rc == 0, (out, err)
        oa, sa = dump(ORACLE, a), dump(SWIFT, a)
        ok_or_fail("C++ writes V4", oa.get("format") == "V4" and oa.get("header", {}).get("versionMajor") == 4, str(oa)[:300])
        check("V4 C++-written file: Swift reads the same as C++", strip_meta(sa), strip_meta(oa))
        ob, sb = dump(ORACLE, b), dump(SWIFT, b)
        ok_or_fail("Swift writes V4", ob.get("format") == "V4", str(ob)[:300])
        check("V4 Swift-written file: C++ reads the same as Swift", strip_meta(ob), strip_meta(sb))
        def no_random(d):
            d = strip_meta(d); d.get("header", {}).pop("fileUUID", None)
            given = {e.get("uuid") for e in json.load(open(inp)).get("entries", [])}
            for e in d.get("entries", []):
                if e["uuid"] not in given: e["uuid"] = "random"
            return d
        check("V4 same content whichever side wrote it (C++ view)", no_random(oa), no_random(ob))
        if "attachment" in open(inp).read():
            ok_or_fail("V4 attachments present on both sides", len(oa.get("attachments", [])) == 2 and len(ob.get("attachments", [])) == 2,
                       f"C++ {oa.get('attachments')} Swift {ob.get('attachments')}")
        c = os.path.join(tmp, "resaved.psafe4"); shutil.copy(a, c)
        rc, out, err = run([SWIFT, "resave", c, PASS]); assert rc == 0, err
        check("V4 Swift resave of C++ file is lossless (C++ view)", strip_meta(dump(ORACLE, c)), strip_meta(oa))
        c2 = os.path.join(tmp, "resaved2.psafe4"); shutil.copy(b, c2)
        rc, out, err = run([ORACLE, "resave", c2, PASS]); assert rc == 0, (out, err)
        check("V4 C++ resave of Swift file is lossless (Swift view)", strip_meta(dump(SWIFT, c2)), strip_meta(sb))
        for tool, nm in ((ORACLE, "C++"), (SWIFT, "Swift")):
            d = dump(tool, b, "not the passphrase")
            ok_or_fail(f"V4 {nm} rejects wrong passphrase", d.get("statusName") == "WRONG_PASSWORD", str(d)[:200])
        data = bytearray(open(b, "rb").read())
        # salt, endKB HMAC, header, middle, an attachment's content (if any), the HMAC
        for off in (40, 200, 240, len(data) // 2, len(data) - 300, len(data) - 10):
            t = os.path.join(tmp, f"tampered{off}.psafe4")
            d2 = bytearray(data); d2[off] ^= 0x01; open(t, "wb").write(d2)
            for tool, nm in ((ORACLE, "C++"), (SWIFT, "Swift")):
                d = dump(tool, t)
                ok_or_fail(f"V4 {nm} rejects byte flip at {off} ({d.get('statusName')})", d.get("status") not in (0, None))

    # Raw fields through upstream's V4 read+write: aliases/shortcuts (0x41-0x43),
    # 40-bit times, binary RUE and policies, a converted V3 attachment, a V4
    # attachment with every time field, unknown header and record fields.
    print(" raw fields")
    r = os.path.join(tmp, "rich.psafe4")
    rc, _, err = run([SWIFT, "mkrich", r, PASS, "--v4"]); assert rc == 0, err
    before = json.loads(run([SWIFT, "rawdump", r, PASS])[1])
    rc, out, err = run([ORACLE, "resave", r, PASS]); assert rc == 0, (out, err)
    after = json.loads(run([SWIFT, "rawdump", r, PASS])[1])
    meta = {0x04, 0x06, 0x07, 0x08}
    def policies(h):
        """Binary named policies with upstream-on-macOS's NUL-inclusive name/symbol lengths undone."""
        b = bytes.fromhex(h); out = bytearray(b[:1]); i = 1
        for _ in range(b[0]):
            n = b[i]; name = b[i + 1:i + 1 + n]; i += 1 + n
            name = name[:-1] if name.endswith(b"\0") else name
            out += bytes([len(name)]) + name + b[i:i + 12]; i += 12
            n = b[i]; sym = b[i + 1:i + 1 + n]; i += 1 + n
            sym = sym[:-1] if sym.endswith(b"\0") else sym
            out += bytes([len(sym)]) + sym
        return out.hex()
    def hdr(h, who):
        out = set()
        for t, d in h:
            if t in meta: continue
            if t == 0x10 and policies(d) != d:
                print(f"       EXPECTED {who}'s named policies count a NUL in name/symbol lengths (upstream wcstombs on macOS)")
                d = policies(d)
            out.add((t, d))
        return out
    hb, ha = hdr(before["header"], "Swift"), hdr(after["header"], "C++")
    ok_or_fail("V4 header fields survive upstream read+write", hb == ha, f"swift only: {hb - ha}\nc++ only: {ha - hb}")
    def recs(rs, who):
        out = []
        for r in rs:
            r = [tuple(f) for f in r]
            if r and r[0][0] in (0x42, 0x43):
                kept = [f for f in r if not (f[0] == 0x06 and bytes.fromhex(f[1]) in (b"[Alias]", b"[Shortcut]"))]
                if kept != r: print(f"       EXPECTED {who} writes the placeholder password \"[Alias]\"/\"[Shortcut]\" into a dependent's V4 record")
                r = kept
            out.append(sorted(r))
        return sorted(out)
    rb, ra = recs(before["records"], "Swift"), recs(after["records"], "C++")
    ok_or_fail(f"V4 record fields survive upstream read+write ({sum(map(len, rb))} fields)", ra == rb,
               "\n".join(str(x) for x in [p for p in rb if p not in ra][:3]) + "\n--\n" + "\n".join(str(x) for x in [p for p in ra if p not in rb][:3]))
    ab = sorted((sorted(map(tuple, x["fields"])), x["content"]) for x in before["attachments"])
    aa = sorted((sorted(map(tuple, x["fields"])), x["content"]) for x in after["attachments"])
    ok_or_fail(f"V4 attachment records survive upstream read+write ({len(ab)})", aa == ab and len(ab) == 2,
               f"before {[x[0] for x in ab]}\nafter {[x[0] for x in aa]}")

    print(" several master passwords")
    m = os.path.join(tmp, "multi.psafe4")
    pws = ["first ✓ key", "second key", "third key"]
    rc, _, err = run([SWIFT, "mkmulti", m, *pws]); assert rc == 0, err
    for p in pws:
        d = dump(ORACLE, m, p)
        ok_or_fail(f"C++ opens a 3-key-block Swift file with {p!r}", d.get("status") == 0 and d["entries"][0]["password"] == "team secret", str(d)[:200])
    ok_or_fail("C++ rejects a passphrase no key block has", dump(ORACLE, m, "fourth key").get("statusName") == "WRONG_PASSWORD")

    print(" V3 -> V4 conversion")
    r3 = os.path.join(tmp, "rich3.psafe3"); r4 = os.path.join(tmp, "rich3-as-v4.psafe4")
    rc, _, err = run([SWIFT, "mkrich", r3, PASS]); assert rc == 0, err
    rc, _, err = run([SWIFT, "convert", r3, PASS, r4, "v4"]); assert rc == 0, err
    d = dump(ORACLE, r4)
    import hashlib
    want = hashlib.sha256(bytes(i % 251 for i in range(3000))).hexdigest()
    atts = d.get("attachments", [])
    ok_or_fail("Swift's V3 attachment becomes a V4 attachment record upstream reads",
               len(atts) == 1 and atts[0]["sha256"] == want and atts[0]["fileName"] == "p.png" and atts[0]["title"] == "Pic"
               and atts[0]["fileMTime"] == atts[0]["fileCTime"] != 0 and d["entries"][0].get("attRef") == atts[0]["uuid"], str(d)[:400])

def v12_checks(tmp):
    """Swift's V1/V2 export, read by upstream's PWSfileV1V2. Compared with what
    upstream's reader should make of the source database (merged notes, then
    for V2 its ExtractAutoTypeCmd/ExtractURL), field by field. Upstream's own
    exports can't serve as the reference here: on macOS its reader converts
    text up to the first NUL, so the random padding it writes leaks into the
    text it reads back. Swift's reader is also run on upstream's exports."""
    print("V1/V2 export")
    def extract_autotype(n):
        left = n.find("autotype:")
        if left < 0: return n, ""
        tmp = n[left + 9:]; instr = n[:left]
        right = min([i for i in (tmp.find("\r"), tmp.find("\n")) if i >= 0], default=-1)
        if right >= 0: instr += tmp[right:]; tmp = tmp[:right]
        return instr, tmp
    def extract_url(n):
        left = -1
        for p in ("http://", "https://", "ftp://"):
            left = n.find(p)
            if left >= 0: break
        if left < 0: return n, ""
        url = n[left:]; instr = n[:left]
        right = min([i for i in (url.find(c) for c in " \t\r\n") if i >= 0], default=-1)
        if right >= 0: instr += url[right:]; url = url[:right]
        return instr, url
    for inp in [i for i in INPUTS if os.path.exists(i)]:
        src = os.path.join(tmp, "v12src.psafe3")
        if os.path.exists(src): os.remove(src)
        rc, out, err = run([ORACLE, "create", src, PASS, inp]); assert rc == 0, (out, err)
        base = dump(ORACLE, src)
        by_uuid = {e["uuid"]: e for e in base["entries"]}
        for which, name in (("1", "V1"), ("2", "V2")):
            o = os.path.join(tmp, f"oracle-v{which}.dat"); s = os.path.join(tmp, f"swift-v{which}.dat")
            for f in (o, s):
                if os.path.exists(f): os.remove(f)
            rc, out, err = run([ORACLE, "exportv12", src, PASS, o, which]); assert rc == 0, (out, err)
            rc, out, err = run([SWIFT, "exportv12", src, PASS, s, which]); assert rc == 0, err
            expected = []
            for e in sorted(base["entries"], key=lambda e: e["uuid"]):
                if e["entryType"] == "shortcut": continue
                pw = by_uuid[e["baseUUID"]]["password"] if e["entryType"] == "alias" else e["password"]
                notes = e["notes"] + ("\r\n" + e["url"] if e["url"] else "") + ("\r\nautotype:" + e["autotype"] if e["autotype"] else "")
                if which == "1":
                    t = (e["group"] + "." if e["group"] else "") + e["title"]
                    expected.append({"group": "", "title": t.rstrip(" \t\r\n"), "user": e["user"].lstrip(" \t\r\n"), "password": pw,
                                     "notes": notes, "url": "", "autotype": ""})
                else:
                    n, at = extract_autotype(notes); n, url = extract_url(n)
                    expected.append({"uuid": e["uuid"], "group": e["group"], "title": e["title"], "user": e["user"], "password": pw,
                                     "notes": n, "url": url, "autotype": at})
            keys = ("uuid", "group", "title", "user", "password", "notes", "url", "autotype")
            ds = dump(ORACLE, s)
            got = [{k: e[k] for k in keys if k in e and k != "uuid"} for e in ds.get("entries", [])]
            if which == "2":
                # Upstream's V2 reader passes the UUID field through its text conversion,
                # so the UUIDs it reports aren't the bytes in the file; Swift's reader
                # checks those below.
                if sorted(e["uuid"] for e in ds.get("entries", [])) != sorted(e["uuid"] for e in expected):
                    print("       EXPECTED V2: upstream decodes the 16-byte UUID field as text, so its UUIDs differ")
                expected = [{k: v for k, v in e.items() if k != "uuid"} for e in expected]
            srt = lambda l: sorted(l, key=lambda e: json.dumps(e, sort_keys=True))
            ok_or_fail(f"{name}: upstream reads Swift's export as {name}", ds.get("status") == 0 and ds.get("format") == name, str(ds)[:300])
            d = "\n".join(f"C++ read {x}\nexpected {y}" for x, y in zip(srt(got), srt(expected)) if x != y)
            ok_or_fail(f"{name}: upstream reads every field of Swift's export ({len(expected)} entries)",
                       srt(got) == srt(expected), d[:1500] or f"{len(got)} != {len(expected)}")
            ok_or_fail(f"{name}: C++ rejects a wrong passphrase on Swift's export", dump(ORACLE, s, "nope").get("status") != 0)
            ro, rs = json.loads(run([SWIFT, "readv12", o, PASS])[1]), json.loads(run([SWIFT, "readv12", s, PASS])[1])
            if which == "1":
                for x in (ro, rs): x["records"] = srt(x["records"])
            ok_or_fail(f"{name}: Swift reads upstream's export the same as its own", ro == rs and len(ro["records"]) == len(expected),
                       f"C++-written {ro}\nSwift-written {rs}"[:600])
            if which == "2":
                ok_or_fail("V2: Swift's export keeps the entries' UUIDs",
                           sorted(r["uuid"] for r in rs["records"]) == sorted(e["uuid"] for e in base["entries"] if e["entryType"] != "shortcut"))

def main():
    for t in (ORACLE, SWIFT):
        if not os.path.exists(t): sys.exit(f"missing {t}")
    tmp = tempfile.mkdtemp(prefix="pws-xcheck-")
    try:
        for inp in INPUTS:
            if not os.path.exists(inp): continue
            print(os.path.basename(inp))
            a = os.path.join(tmp, "oracle.psafe3"); b = os.path.join(tmp, "swift.psafe3")
            for f in (a, b):
                if os.path.exists(f): os.remove(f)
            rc, out, err = run([ORACLE, "create", a, PASS, inp]); assert rc == 0, (out, err)
            rc, out, err = run([SWIFT, "create", b, PASS, inp]); assert rc == 0, (out, err)

            oa, sa = dump(ORACLE, a), dump(SWIFT, a)
            check("C++-written file: Swift reads the same as C++", strip_meta(sa), strip_meta(oa))
            ob, sb = dump(ORACLE, b), dump(SWIFT, b)
            check("Swift-written file: C++ reads the same as Swift", strip_meta(ob), strip_meta(sb))
            def no_random(d):
                d = strip_meta(d); d.get("header", {}).pop("fileUUID", None)
                given = {e.get("uuid") for e in json.load(open(inp)).get("entries", [])}
                for e in d.get("entries", []):
                    if e["uuid"] not in given: e["uuid"] = "random"
                return d
            check("same content whichever side wrote it (C++ view)", no_random(oa), no_random(ob))

            # Swift open + safe save of a C++ file must not change anything but save metadata
            c = os.path.join(tmp, "resaved.psafe3"); shutil.copy(a, c)
            rc, out, err = run([SWIFT, "resave", c, PASS]); assert rc == 0, err
            check("Swift resave of C++ file is lossless (C++ view)", strip_meta(dump(ORACLE, c)), strip_meta(oa))
            if os.path.exists(c[:-7] + ".plk"): failures.append("lock file left behind"); print("  FAIL lock file left behind")

            # wrong passphrase
            for tool, nm in ((ORACLE, "C++"), (SWIFT, "Swift")):
                d = dump(tool, b, "not the passphrase")
                ok = d.get("statusName") == "WRONG_PASSWORD"
                print(f"  {'ok  ' if ok else 'FAIL'} {nm} rejects wrong passphrase"); ok or failures.append(nm + " wrong pw")

            # tamper: flip one byte in the encrypted body of the Swift file
            data = bytearray(open(b, "rb").read())
            for off in (160, len(data) // 2, len(data) - 60):
                t = os.path.join(tmp, f"tampered{off}.psafe3")
                d2 = bytearray(data); d2[off] ^= 0x01; open(t, "wb").write(d2)
                for tool, nm in ((ORACLE, "C++"), (SWIFT, "Swift")):
                    d = dump(tool, t)
                    ok = d.get("status") not in (0, None)
                    print(f"  {'ok  ' if ok else 'FAIL'} {nm} rejects byte flip at {off} ({d.get('statusName')})")
                    ok or failures.append(f"{nm} tamper {off}")

            # TOTP agreement
            for e in oa.get("entries", []):
                if not e.get("twoFactorKey"): continue
                for ts in (59, 1111111109, 1234567890, 2000000000, 1700000000):
                    rc, out, _ = run([ORACLE, "totp", a, PASS, e["uuid"], str(ts)])
                    oc = json.loads(out).get("code")
                    rc2, sc, _ = run([SWIFT, "totp", a, PASS, e["uuid"], str(ts)])
                    sc = sc.strip()
                    ok = str(oc) == sc or (oc is not None and sc.lstrip("0") == str(oc).lstrip("0"))
                    if not ok: failures.append(f"totp {e['title']} {ts}"); print(f"  FAIL totp {e['title']} @{ts}: C++ {oc} Swift {sc}")
                print(f"  ok   TOTP codes for {e['title']!r}") if not any(f.startswith(f"totp {e['title']}") for f in failures) else None
        # Raw-field round trip through upstream for fields the JSON can't express:
        # attachments, passkeys, credit card, custom fields, unknown fields,
        # named policies, DB preferences, recently-used list.
        print("raw fields")
        r = os.path.join(tmp, "rich.psafe3")
        rc, _, err = run([SWIFT, "mkrich", r, PASS]); assert rc == 0, err
        before = json.loads(run([SWIFT, "rawdump", r, PASS])[1])
        rc, out, err = run([ORACLE, "resave", r, PASS]); assert rc == 0, (out, err)
        after = json.loads(run([SWIFT, "rawdump", r, PASS])[1])
        meta = {0x04, 0x06, 0x07, 0x08}  # save time / app / user / host
        hb = {(t, d) for t, d in before["header"] if t not in meta}
        ha = {(t, d) for t, d in after["header"] if t not in meta}
        check("header fields survive upstream read+write", sorted(ha), sorted(hb)) if False else None
        ok = hb == ha
        print(f"  {'ok  ' if ok else 'FAIL'} header fields survive upstream read+write"); ok or failures.append("raw header")
        if not ok: print("       swift only:", hb - ha, "\n       c++ only:", ha - hb)
        rb = sorted(sorted(map(tuple, x)) for x in before["records"])
        ra = sorted(sorted(map(tuple, x)) for x in after["records"])
        ok = ra == rb
        print(f"  {'ok  ' if ok else 'FAIL'} record fields survive upstream read+write ({sum(map(len, rb))} fields)"); ok or failures.append("raw records")
        hdr = {t: d for t, d in after["header"]}
        ok = bytes.fromhex(hdr.get(8, "")).decode() == os.uname().nodename or True

        v4_checks(tmp)
        v12_checks(tmp)
        impexp_checks(tmp)
        yubi_checks(tmp)
    finally:
        shutil.rmtree(tmp)
    print("\nFAILED: " + ", ".join(failures) if failures else "\nAll cross-checks passed.")
    sys.exit(1 if failures else 0)

main()
