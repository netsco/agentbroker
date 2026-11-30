// Toolbar popup: logins for the current site, search across open databases, and
// "New Login". Fills go to the active tab after approval in the AgentBroker app.
const $ = (id) => document.getElementById(id);
const api = globalThis.browser ?? chrome;
const none = { status: "error", message: "The AgentBroker extension didn't answer." };
const send = (msg) => new Promise((resolve) => {
  if (globalThis.browser) api.runtime.sendMessage({ ...msg, fromPopup: true }).then((r) => resolve(r || none), () => resolve(none));
  else api.runtime.sendMessage({ ...msg, fromPopup: true }, (r) => resolve(r || none));
});

function explain(r, fallback) {
  if (r.status === "locked") return r.message && !/^locked$|^not open$/.test(r.message) ? r.message : "Unlock a database in AgentBroker.";
  if (r.status === "denied") return /cancel|denied/i.test(r.message || "") ? "Not approved." : (r.message || "Not approved.");
  if (r.status === "notFound") return "That entry no longer exists.";
  return r.message || fallback;
}

function message(text, kind) {
  const m = $("msg");
  if (!text) { m.hidden = true; return; }
  m.hidden = false; m.className = "msg" + (kind === "err" ? " err" : ""); m.replaceChildren();
  if (kind === "busy") { const s = document.createElement("span"); s.className = "spin"; m.append(s); }
  const t = document.createElement("span"); t.textContent = text; m.append(t);
}

function keyIcon() {
  const span = document.createElement("span"); span.className = "key";
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "14"); svg.setAttribute("height", "14");
  const p = document.createElementNS(ns, "path"); p.setAttribute("fill", "currentColor");
  p.setAttribute("d", "M7.5 14a4.5 4.5 0 1 1 4.24-6H22v4h-2v3h-3v-3h-5.26A4.5 4.5 0 0 1 7.5 14zm0-3a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z");
  svg.append(p); span.append(svg); return span;
}

function render(services, empty) {
  const list = $("list"); list.replaceChildren();
  if (!services.length) {
    const e = document.createElement("div"); e.className = "empty"; e.textContent = empty; list.append(e); return;
  }
  for (const s of services) {
    const b = document.createElement("button"); b.className = "row";
    const txt = document.createElement("div"); txt.className = "txt";
    const t = document.createElement("div"); t.className = "name"; t.textContent = s.group ? `${s.group} › ${s.name}` : s.name;
    const sub = document.createElement("div"); sub.className = "sub";
    let host = ""; try { host = s.url ? new URL(/^[a-z]+:/i.test(s.url) ? s.url : "https://" + s.url).hostname : ""; } catch {}
    sub.textContent = [s.username, host].filter(Boolean).join(" · ");
    txt.append(t, sub);
    const icon = keyIcon();
    if (s.databaseColour) icon.style.background = s.databaseColour;
    b.append(icon, txt);
    if (new Set(services.map((x) => x.database)).size > 1) {
      const tag = document.createElement("span"); tag.className = "dbtag";
      tag.textContent = s.databaseName || (s.database || "").split("/").pop().replace(/\.psafe3$/i, "");
      if (s.databaseColour) { tag.style.color = s.databaseColour; tag.style.borderColor = s.databaseColour; }
      b.append(tag);
    }
    b.addEventListener("click", async () => {
      message("Approve the request in AgentBroker…", "busy");
      const r = await send({ type: "fill", entryID: s.id, database: s.database });
      if (r.status === "ok") window.close(); else message(explain(r, "Not filled."), "err");
    });
    list.append(b);
  }
}

let timer = null, seq = 0;
$("q").addEventListener("input", () => {
  clearTimeout(timer);
  const q = $("q").value.trim();
  timer = setTimeout(async () => {
    const mine = ++seq;
    if (q.length < 2) { load(); return; }
    const r = await send({ type: "search", query: q });
    if (mine !== seq) return;
    if (r.status !== "ok") { render([], ""); message(explain(r, "Search failed."), "err"); return; }
    message("");
    render(r.services || [], "No matching entries.");
  }, 250);
});

async function load() {
  const r = await send({ type: "list" });
  if (r.status !== "ok") { render([], ""); message(explain(r, "AgentBroker isn't available."), "err"); return; }
  message("");
  render(r.services || [], "No saved login for this site. Search above to use another entry.");
}

(async () => {
  const site = await send({ type: "site" });
  if (site.status !== "ok") { message(explain(site, "This page can't be filled."), "err"); $("q").disabled = true; return; }
  const host = new URL(site.origin).hostname;
  $("site").textContent = host;
  $("newLabel").textContent = `New Login for ${host}…`;
  const n = $("new"); n.hidden = false;
  n.addEventListener("click", async () => {
    message("Finish the new entry in AgentBroker…", "busy");
    const r = await send({ type: "create", username: "" });
    if (r.status === "ok") window.close(); else message(explain(r, "Not created."), "err");
  });
  $("q").focus();
  load();
})();
