#!/usr/bin/env python3
"""Copy upstream Password Safe HTML help into App/Resources/help/.

Layout produced (re-runnable; the output directory is rebuilt each time):
  help/index.html              English table of contents (from help/default/pwsafe.hhc)
  help/html/...                English pages, plus only the images/css/js they reference
  help/<lang>/index.html       translated TOC, with help/<lang>/html/... pages
Pages are re-encoded as UTF-8 with a matching <meta charset>.
Standard library only.  Usage: python3 tools/import_help.py
"""
import html
import os
import re
import shutil
from html.parser import HTMLParser
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UP = os.path.join(ROOT, "upstream", "pwsafe", "help")
OUT = os.path.join(ROOT, "App", "Resources", "help")

# (output dir ("" = English root), upstream dir, legacy code page, title, back-link label)
SETS = [
    ("", "default", "cp1252", "Password Safe Help", "Contents"),
    ("de", "pwsafeDE", "cp1252", "Password Safe Hilfe", "Inhalt"),
    ("es", "pwsafeES", "cp1252", "Ayuda de Password Safe", "Contenido"),
    ("fr", "pwsafeFR", "cp1252", "Aide de Password Safe", "Sommaire"),
    ("ru", "pwsafeRU", "cp1251", "Справка Password Safe", "Содержание"),
    ("sk", "pwsafeSK", "cp1250", "Pomocník Password Safe", "Obsah"),
    ("zh-Hans", "pwsafeZH", "gbk", "Password Safe 帮助", "目录"),
]
# pwsafePL is skipped: its html/ folder holds only images (pages were never committed).
LANG_NAMES = {"de": "Deutsch", "es": "Español", "fr": "Français (old version 2 help)", "ru": "Русский",
              "sk": "Slovenčina", "zh-Hans": "简体中文"}
CHARSET_ALIASES = {"iso-8859-1": "cp1252", "windows-1252": "cp1252", "windows-1251": "cp1251",
                   "windows-1250": "cp1250", "iso-2052": "gbk", "gb2312": "gbk"}


def decode(raw, fallback):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    m = re.search(rb'charset\s*=\s*["\']?([A-Za-z0-9_-]+)', raw[:3000], re.I)
    enc = fallback
    if m:
        enc = CHARSET_ALIASES.get(m.group(1).decode().lower(), m.group(1).decode())
        if enc.lower() == "utf-8":
            enc = fallback
    return raw.decode(enc, errors="replace")


class TOCParser(HTMLParser):
    """Parses an HTML Help .hhc sitemap into nested [(name, local, children)]."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = []
        self.stack = [self.root]
        self.obj = None
        self.last = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "ul":
            parent = self.stack[-1]
            if self.last is not None and self.last in parent:
                self.stack.append(self.last[2])
            else:
                self.stack.append(parent)
        elif tag == "object" and (a.get("type") or "").lower() == "text/sitemap":
            self.obj = {}
        elif tag == "param" and self.obj is not None:
            self.obj[(a.get("name") or "").lower()] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "ul" and len(self.stack) > 1:
            self.stack.pop()
            self.last = None
        elif tag == "object" and self.obj is not None:
            node = (self.obj.get("name", ""), self.obj.get("local"), [])
            self.stack[-1].append(node)
            self.last = node
            self.obj = None


REF_RE = re.compile(r'(?:href|src|background)\s*=\s*["\']([^"\']+)["\']', re.I)
CSS_URL_RE = re.compile(r'url\(\s*["\']?([^"\')]+)["\']?\s*\)', re.I)
JS_FILE_RE = re.compile(r'["\']([^"\']+\.(?:png|jpe?g|gif|html?|css|js))["\']', re.I)


def local_ref(ref):
    ref = ref.strip()
    if not ref or ref.startswith(("#", "mailto:", "javascript:", "data:")) or re.match(r"^[a-z][a-z0-9+.-]*:", ref, re.I):
        return None
    ref = ref.split("#", 1)[0].split("?", 1)[0]
    return unquote(ref).replace("\\", "/") or None


def set_charset(text):
    text = re.sub(r'<meta[^>]+charset[^>]*>', '', text, flags=re.I)
    m = re.search(r'<head[^>]*>', text, re.I)
    tag = '<meta charset="UTF-8">'
    return text[:m.end()] + "\n" + tag + text[m.end():] if m else tag + "\n" + text


def find_case_insensitive(base, rel):
    """Resolve rel under base, tolerating case differences (help was authored on Windows)."""
    p = os.path.normpath(os.path.join(base, rel))
    if os.path.exists(p):
        return p
    cur = base
    for part in os.path.relpath(p, base).split(os.sep):
        if part == "..":
            cur = os.path.dirname(cur); continue
        if not os.path.isdir(cur):
            return None
        hits = [n for n in os.listdir(cur) if n.lower() == part.lower()]
        if not hits:
            return None
        cur = os.path.join(cur, hits[0])
    return cur


def toc_html(nodes, prefix=""):
    out = ["<ul>"]
    for name, local, kids in nodes:
        label = html.escape(name)
        if local:
            out.append('<li><a href="%s%s">%s</a>' % (prefix, html.escape(local.replace("\\", "/")), label))
        else:
            out.append("<li><strong>%s</strong>" % label)
        if kids:
            out.append(toc_html(kids, prefix))
        out.append("</li>")
    out.append("</ul>")
    return "\n".join(out)


def page(title, body, lang):
    return ("<!DOCTYPE html>\n<html lang=\"%s\"><head><meta charset=\"UTF-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "<title>%s</title>\n<style>\n"
            ":root{color-scheme:light dark}body{font:14px -apple-system,BlinkMacSystemFont,sans-serif;"
            "max-width:46em;margin:2em auto;padding:0 16px;line-height:1.45}"
            "ul{list-style:none;padding-left:1.2em}body>ul{padding-left:0}li{margin:.2em 0}"
            "a{text-decoration:none}a:hover{text-decoration:underline}.langs{margin-top:2em;font-size:13px}\n"
            "</style></head><body>\n<h1>%s</h1>\n%s\n</body></html>\n") % (lang, html.escape(title), html.escape(title), body)


def collect_nodes(nodes):
    for name, local, kids in nodes:
        if local:
            yield local
        yield from collect_nodes(kids)


def import_set(outdir, updir, codepage, title):
    src = os.path.join(UP, updir)
    hhc = [f for f in os.listdir(src) if f.lower().endswith(".hhc")][0]
    raw = open(os.path.join(src, hhc), "rb").read()
    parser = TOCParser()
    parser.feed(decode(raw, codepage))
    toc = parser.root
    dst = os.path.join(OUT, outdir) if outdir else OUT
    todo = [l.replace("\\", "/") for l in collect_nodes(toc)]
    done, missing, nbytes = set(), [], 0
    while todo:
        rel = os.path.normpath(todo.pop()).replace(os.sep, "/")
        if rel in done or rel.startswith(".."):
            continue
        done.add(rel)
        sp = find_case_insensitive(src, rel)
        if not sp or not os.path.isfile(sp):
            missing.append(rel); continue
        dp = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(dp), exist_ok=True)
        ext = os.path.splitext(rel)[1].lower()
        here = os.path.dirname(rel)
        if ext in (".html", ".htm", ".css", ".js"):
            text = decode(open(sp, "rb").read(), codepage)
            refs = REF_RE.findall(text) + CSS_URL_RE.findall(text)
            if ext == ".js":
                refs += JS_FILE_RE.findall(text)
            for r in refs:
                lr = local_ref(r)
                if lr:
                    todo.append(os.path.normpath(os.path.join(here, lr)).replace(os.sep, "/"))
            if ext in (".html", ".htm"):
                # Windows-style separators (images\x.jpg, images%5Cx.jpg) don't resolve in WebKit
                text = REF_RE.sub(lambda m: m.group(0).replace("%5C", "/").replace("%5c", "/").replace("\\", "/"), text)
                text = set_charset(text)
            data = text.encode("utf-8")
            open(dp, "wb").write(data)
            nbytes += len(data)
        else:
            shutil.copyfile(sp, dp)
            nbytes += os.path.getsize(sp)
    return toc, len(done) - len(missing), missing, nbytes


def main():
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT)
    results = {}
    for outdir, updir, cp, title, _ in SETS:
        toc, n, missing, nbytes = import_set(outdir, updir, cp, title)
        results[outdir] = toc
        print("%-8s %-9s %4d files  %5.1f MB  missing refs: %d%s" % (
            outdir or "en", updir, n, nbytes / 1e6, len(missing),
            (" (" + ", ".join(sorted(missing)[:6]) + (" …" if len(missing) > 6 else "") + ")") if missing else ""))
    langs = "".join('<li><a href="%s/index.html">%s</a></li>' % (o, html.escape(LANG_NAMES[o])) for o, *_ in SETS if o)
    for outdir, _, _, title, back in SETS:
        body = toc_html(results[outdir])
        if outdir:
            body += '\n<p class="langs"><a href="../index.html">English</a></p>'
            path = os.path.join(OUT, outdir, "index.html")
            lang = outdir
        else:
            body += '\n<div class="langs">Other languages:<ul>%s</ul></div>' % langs
            path = os.path.join(OUT, "index.html")
            lang = "en"
        open(path, "w", encoding="utf-8").write(page(title, body, lang))


if __name__ == "__main__":
    main()
