#!/usr/bin/env python3
"""Build App/Resources/Localizable.xcstrings from upstream Password Safe .po files.

Re-runnable: scans App/Sources for L("...") / NSLocalizedString("..." literals, looks up
each key in the upstream Windows .po files (then wx), and rewrites the String Catalog.
Writes a coverage report to .scratch/l10n-report.txt.

Usage: python3 tools/po2xcstrings.py [--quiet]
Standard library only.
"""
import difflib
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = os.path.join(ROOT, "App", "Sources")
OUT = os.path.join(ROOT, "App", "Resources", "Localizable.xcstrings")
REPORT = os.path.join(ROOT, ".scratch", "l10n-report.txt")
PO_DIRS = [  # order = priority
    ("win", os.path.join(ROOT, "upstream", "pwsafe", "src", "ui", "Windows", "I18N", "pos")),
    ("wx", os.path.join(ROOT, "upstream", "pwsafe", "src", "ui", "wxWidgets", "I18N", "pos")),
]
LOCALE_MAP = {"cz": "cs", "dk": "da", "kr": "ko", "zh": "zh-Hans", "zh_CN": "zh-Hans",
              "pt_br": "pt-BR", "ko_KR": "ko"}

# ---------------------------------------------------------------- PO parsing

_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "a": "\a", "b": "\b",
        "f": "\f", "v": "\v", "'": "'", "?": "?"}


def c_unescape(s):
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nx = s[i + 1]
            if nx in _ESC:
                out.append(_ESC[nx]); i += 2; continue
            m = re.match(r"[0-7]{1,3}", s[i + 1:])
            if m:
                out.append(chr(int(m.group(0), 8))); i += 1 + len(m.group(0)); continue
            if nx == "x":
                m = re.match(r"[0-9a-fA-F]+", s[i + 2:])
                if m:
                    out.append(chr(int(m.group(0), 16))); i += 2 + len(m.group(0)); continue
            out.append(nx); i += 2; continue
        out.append(ch); i += 1
    return "".join(out)


def parse_po(path):
    """Return list of dicts: ctxt, id, id_plural, strs (list), fuzzy."""
    raw = open(path, "rb").read()
    m = re.search(rb"charset=([A-Za-z0-9_-]+)", raw[:4000])
    enc = m.group(1).decode() if m else "utf-8"
    if enc.upper() == "CHARSET":
        enc = "utf-8"
    text = raw.decode(enc, errors="replace").lstrip("﻿")

    entries, cur, field, flags = [], None, None, set()

    def flush():
        nonlocal cur, flags
        if cur is not None and "id" in cur:
            cur["fuzzy"] = "fuzzy" in flags
            strs = cur.get("strs", {})
            cur["strs"] = [strs[k] for k in sorted(strs)]
            entries.append(cur)
        cur, flags = None, set()

    for line in text.splitlines():
        line = line.strip()
        if not line:
            flush(); field = None; continue
        if line.startswith("#~"):  # obsolete entry
            continue
        if line.startswith("#,"):
            if cur is not None and "id" in cur and "strs" in cur:
                flush()
            flags |= {f.strip() for f in line[2:].split(",")}
            continue
        if line.startswith("#"):
            continue
        m = re.match(r'^(msgctxt|msgid_plural|msgid|msgstr(?:\[(\d+)\])?)\s+"(.*)"$', line)
        if m:
            kw = m.group(1)
            if kw in ("msgctxt", "msgid") and cur is not None and "strs" in cur:
                flush()
            if cur is None:
                cur = {"ctxt": None, "id_plural": None}
            val = c_unescape(m.group(3))
            if kw == "msgctxt":
                cur["ctxt"] = val; field = ("ctxt",)
            elif kw == "msgid":
                cur["id"] = val; field = ("id",)
            elif kw == "msgid_plural":
                cur["id_plural"] = val; field = ("id_plural",)
            else:
                idx = int(m.group(2) or 0)
                cur.setdefault("strs", {})[idx] = val; field = ("strs", idx)
            continue
        m = re.match(r'^"(.*)"$', line)
        if m and cur is not None and field:
            val = c_unescape(m.group(1))
            if field[0] == "strs":
                cur["strs"][field[1]] += val
            else:
                cur[field[0]] = (cur[field[0]] or "") + val
    flush()
    return entries

# ---------------------------------------------------------------- normalisation

_CJK_MNEMONIC = re.compile(r"\s*[(（]&[^)）]?[)）]")
_PRINTF = re.compile(r"%(?:(\d+)\$)?[-+ #0]*\d*(?:\.\d+)?(hh|h|ll|l|L|I64|I32|z|j|t)?(Ts|[sSdiuxXoceEfgGp@])|%(\d+)(?!\$)|%%")


def strip_mnemonics(s):
    s = _CJK_MNEMONIC.sub("", s)
    s = s.replace("&&", "\0")
    s = s.replace("&", "")
    return s.replace("\0", "&")


def convert_printf(s):
    def rep(m):
        if m.group(0) == "%%":
            return "%%"
        if m.group(4):  # MFC FormatMessage %1
            return "%%%s$@" % m.group(4)
        pos = "%s$" % m.group(1) if m.group(1) else ""
        conv = m.group(3)
        length = m.group(2) or ""
        if conv in ("s", "S", "@", "Ts"):  # %Ts is a wx string
            return "%" + pos + "@"
        # keep the original spec otherwise (but drop MS length modifiers)
        spec = m.group(0)
        if length in ("I64", "I32"):
            spec = spec.replace(length, "ll" if length == "I64" else "")
        return spec
    return _PRINTF.sub(rep, s)


def spec_signature(s):
    """Ordered list of argument types, honouring positional %n$."""
    seq, pos_map, i = [], {}, 0
    for m in re.finditer(r"%(?:(\d+)\$)?[-+ #0]*\d*(?:\.\d+)?(hh|h|ll|l|q|z|j|t)?([@dDiuUxXoOcCeEfgGps])|%%", s):
        if m.group(0) == "%%":
            continue
        t = m.group(3)
        t = {"i": "d", "D": "d", "u": "d", "U": "d", "x": "d", "X": "d", "o": "d", "O": "d", "c": "d",
             "C": "d", "e": "f", "E": "f", "g": "f", "G": "f"}.get(t, t)
        t = (m.group(2) or "").replace("hh", "").replace("h", "") + t
        if m.group(1):
            pos_map[int(m.group(1))] = t
        else:
            i += 1
            pos_map[i] = t
    return [pos_map[k] for k in sorted(pos_map)]


def base_norm(s):
    """Normalise an upstream string the way app keys are written."""
    s = strip_mnemonics(s)
    s = convert_printf(s)
    return s


def variants(s):
    """Lookup keys to try for an upstream msgid, most exact first. Returns (tier, key)."""
    out = []
    def add(tier, k):
        if k and (tier, k) not in out:
            out.append((tier, k))
    add("exact", s)
    n = base_norm(s)
    add("norm", n)
    add("norm", n.replace("...", "…"))
    t = n.split("\t", 1)[0].rstrip()
    add("tab", t)
    add("tab", t.replace("...", "…"))
    for k in list(out):
        add(k[0], k[1].strip())
    for k in list(out):
        v = k[1]
        if v.rstrip().endswith(":"):
            add("colon", v.rstrip()[:-1].rstrip())
    return out


def norm_translation(msgstr, msgid, key):
    """Bring a translation in line with how the app key differs from the msgid."""
    s = base_norm(msgstr)
    if "\t" not in key and "\t" in s and "\t" in msgid:
        s = s.split("\t", 1)[0].rstrip()
    if "…" in key and "..." in s:
        s = s.replace("...", "…")
    if key == key.strip():
        s = s.strip()
    if "  " not in key:  # "Foo & Bar" mnemonics leave a double space
        s = re.sub(r"(?<=\S) {2,}(?=\S)", " ", s)
    if not key.rstrip().endswith(":"):
        s2 = s.rstrip()
        if s2.endswith((":", "：")):
            s = s2[:-1].rstrip()
    return s

# ---------------------------------------------------------------- app keys

_KEY_RE = re.compile(r'(?<![\w.])(?:L|NSLocalizedString)\(\s*"((?:[^"\\\n]|\\.)*)"')


def swift_unescape(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            nx = s[i + 1]
            if nx == "n": out.append("\n")
            elif nx == "t": out.append("\t")
            elif nx == "r": out.append("\r")
            elif nx == "0": out.append("\0")
            elif nx == "u" and s[i + 2:i + 3] == "{":
                j = s.index("}", i)
                out.append(chr(int(s[i + 3:j], 16))); i = j + 1; continue
            else: out.append(nx)  # \" \\ \'
            i += 2; continue
        out.append(s[i]); i += 1
    return "".join(out)


def scan_keys():
    keys, interpolated = {}, []
    for dirpath, _, files in os.walk(SOURCES):
        for f in sorted(files):
            if not f.endswith(".swift"):
                continue
            p = os.path.join(dirpath, f)
            src = open(p, encoding="utf-8").read()
            for m in _KEY_RE.finditer(src):
                lit = m.group(1)
                rel = os.path.relpath(p, ROOT)
                if "\\(" in lit:
                    interpolated.append((rel, lit)); continue
                k = swift_unescape(lit)
                if k:
                    keys.setdefault(k, set()).add(rel)
    return keys, interpolated

# ---------------------------------------------------------------- main


def load_tables():
    """locale -> list of (source, entries) in priority order."""
    tables = {}
    for src, d in PO_DIRS:
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            m = re.match(r"pwsafe_(.+)\.po$", f)
            if not m:
                continue
            loc = LOCALE_MAP.get(m.group(1), m.group(1))
            tables.setdefault(loc, []).append((src, f, parse_po(os.path.join(d, f))))
    for loc in WX_ONLY:
        if loc in tables:
            tables[loc] = [t for t in tables[loc] if t[0] == "wx"]
    return tables


# Upstream Windows kr.po is badly misaligned ("Change Master Password" -> "change font",
# "Lock password database" -> "open password database"). A glossary check against the wx
# file still let many wrong entries through, so for these locales only wx is used.
WX_ONLY = {"ko"}


def build_index(entries):
    """key variant -> (tier, msgid, msgstr). First (= best) wins per tier."""
    idx = {}
    for e in entries:
        if not e["id"] or e["fuzzy"] or not e["strs"] or not e["strs"][0].strip():
            continue
        if e["id"].startswith("ID:"):
            continue
        pairs = [(e["id"], e["strs"][0])]
        if e["id_plural"] and len(e["strs"]) > 1:
            pairs.append((e["id_plural"], e["strs"][-1]))
        for mid, mstr in pairs:
            for tier, k in variants(mid):
                slot = idx.setdefault(k, {})
                # prefer entries without context
                if tier not in slot or (slot[tier][3] and not e["ctxt"]):
                    slot[tier] = (tier, mid, mstr, e["ctxt"])
    return idx


TIERS = ["exact", "norm", "tab", "colon"]


def lookup(indexes, key):
    """indexes: list of (src, idx). Tries exact key, '...' form, then case-insensitive."""
    cands = [("", key)]
    if "…" in key:
        cands.append(("", key.replace("…", "...")))
    for tier in TIERS:
        for src, idx in indexes:
            for _, k in cands:
                hit = idx.get(k, {}).get(tier)
                if hit:
                    return src, hit
    return None, None


def write_atomic(path, text):
    if os.path.exists(path) and open(path, encoding="utf-8").read() == text:
        return False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)
    return True


def main():
    quiet = "--quiet" in sys.argv
    keys, interpolated = scan_keys()
    tables = load_tables()
    locales = sorted(tables)

    # per-locale indexes, plus a combined lowercase index for case-insensitive fallback
    loc_idx = {}
    for loc in locales:
        loc_idx[loc] = [(src, build_index(ents)) for src, _, ents in tables[loc]]
    ci_idx = {}
    for loc in locales:
        for src, idx in loc_idx[loc]:
            for k, slot in idx.items():
                ci_idx.setdefault((loc, k.lower()), []).append((src, slot))

    strings, coverage, dropped, matched_any, ci_used = {}, {l: 0 for l in locales}, [], set(), []
    tier_counts = {}
    for key in sorted(keys):
        locs = {}
        key_sig = spec_signature(key)
        for loc in locales:
            def find(k0):
                src, hit = lookup(loc_idx[loc], k0)
                if hit:
                    return src, hit, hit[0]
                for k in [k0.lower()] + ([k0.replace("…", "...").lower()] if "…" in k0 else []):
                    for s2, slot in ci_idx.get((loc, k), []):
                        for t in TIERS:
                            if t in slot:
                                return s2, slot[t], "case"
                return None, None, None
            src, hit, tier = find(key)
            ell = None
            if not hit and key.endswith("…"):  # macOS adds "…" where Windows had none
                src, hit, tier = find(key[:-1].rstrip()); ell = "add"
            elif not hit:  # Windows had "..." where the macOS item opens no dialog
                src, hit, tier = find(key + "…"); ell = "strip"
            if not hit:
                continue
            if ell:
                tier = "ellipsis"
            _, msgid, msgstr, _ = hit
            tr = norm_translation(msgstr, msgid, key)
            if ell == "strip":
                tr = re.sub(r"(?:\s*(?:…|\.{3,}))+$", "", tr)
            elif ell == "add" and not tr.endswith(("…", "...")):
                tr += "…"
            if spec_signature(tr) != key_sig:
                dropped.append((loc, key, msgstr)); continue
            if tr == key:  # untranslated upstream; the English fallback is identical
                continue
            locs[loc] = {"stringUnit": {"state": "translated", "value": tr}}
            coverage[loc] += 1
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
            if tier == "case":
                ci_used.append((loc, key, msgid))
            matched_any.add(key)
        entry = {"extractionState": "manual"}
        if locs:
            entry["localizations"] = dict(sorted(locs.items()))
        strings[key] = entry

    catalog = {"sourceLanguage": "en", "strings": strings, "version": "1.0"}
    text = json.dumps(catalog, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    changed = write_atomic(OUT, text)

    # ---- report
    unmatched = sorted(k for k in keys if k not in matched_any)
    all_ids = set()
    for loc in locales:
        for _, _, ents in tables[loc]:
            for e in ents:
                if e["id"] and not e["id"].startswith("ID:"):
                    all_ids.add(e["id"])
    norm_ids = {}
    for mid in sorted(all_ids):
        n = base_norm(mid).split("\t", 1)[0].strip().replace("...", "…")
        if n.endswith(":"):
            n = n[:-1].rstrip()
        norm_ids.setdefault(n, mid)
    near = []
    nkeys = list(norm_ids)
    for k in unmatched:
        best = difflib.get_close_matches(k, nkeys, n=1, cutoff=0.6)
        if best:
            near.append((difflib.SequenceMatcher(None, k, best[0]).ratio(), k, norm_ids[best[0]]))
    near.sort(key=lambda t: -t[0])

    lines = ["Localizable.xcstrings coverage (generated by tools/po2xcstrings.py)",
             "App keys: %d   matched in >=1 language: %d   unmatched: %d" % (len(keys), len(matched_any), len(unmatched)),
             "Match tiers used (all languages): %s" % ", ".join("%s=%d" % kv for kv in sorted(tier_counts.items())),
             "", "Per-language coverage:"]
    for loc in locales:
        srcs = "+".join("%s:%s" % (s, f) for s, f, _ in tables[loc])
        lines.append("  %-8s %4d / %d  (%5.1f%%)  [%s]" % (loc, coverage[loc], len(keys),
                     100.0 * coverage[loc] / max(1, len(keys)), srcs))
    lines += ["", "Unmatched app strings (%d):" % len(unmatched)]
    lines += ["  " + json.dumps(k, ensure_ascii=False) for k in unmatched]
    lines += ["", "Closest upstream msgids for unmatched keys (top 40, ratio / app key / upstream msgid):"]
    lines += ["  %.2f  %s  <-  %s" % (r, json.dumps(k, ensure_ascii=False), json.dumps(m, ensure_ascii=False)) for r, k, m in near[:40]]
    lines += ["", "Case-insensitive matches used (%d):" % len(ci_used)]
    seen = set()
    for loc, k, m in ci_used:
        if k not in seen:
            seen.add(k); lines.append("  %s  <-  %s" % (json.dumps(k, ensure_ascii=False), json.dumps(m, ensure_ascii=False)))
    lines += ["", "Windows .po files ignored (misaligned upstream): %s" % ", ".join(sorted(WX_ONLY))]
    lines += ["", "Translations dropped for format-specifier mismatch (%d):" % len(dropped)]
    lines += ["  [%s] %s  ->  %s" % (l, json.dumps(k, ensure_ascii=False), json.dumps(s, ensure_ascii=False)) for l, k, s in dropped]
    lines += ["", "Skipped literals with Swift interpolation (not localisable as keys) (%d):" % len(interpolated)]
    lines += ["  %s: %s" % (p, s) for p, s in interpolated]
    write_atomic(REPORT, "\n".join(lines) + "\n")

    if not quiet:
        print("\n".join(lines[:5 + len(locales)]))
        print("Catalog %s: %s" % ("written" if changed else "unchanged", os.path.relpath(OUT, ROOT)))
        print("Report: %s" % os.path.relpath(REPORT, ROOT))


if __name__ == "__main__":
    main()
