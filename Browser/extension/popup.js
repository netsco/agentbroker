// Toolbar popup: logins for the current site, search across open databases, and
// "New login". Fills go to the active tab after approval in the Password Safe app.
const $ = (id) => document.getElementById(id);
const send = (msg) => new Promise((resolve) => chrome.runtime.sendMessage({ ...msg, fromPopup: true },
  (r) => resolve(r || { status: "error", message: "No answer from the extension." })));

function status(text, isError) { const s = $("status"); s.textContent = text || ""; s.className = "note" + (isError ? " err" : ""); }

function render(services, empty) {
  const list = $("list"); list.replaceChildren();
  if (!services.length) { status(empty); return; }
  status("");
  for (const s of services) {
    const b = document.createElement("button"); b.className = "row";
    const t = document.createElement("div"); t.textContent = s.group ? `${s.group} › ${s.name}` : s.name;
    const sub = document.createElement("div"); sub.className = "sub";
    let host = ""; try { host = s.url ? new URL(/^[a-z]+:/i.test(s.url) ? s.url : "https://" + s.url).hostname : ""; } catch {}
    sub.textContent = [s.username, host, s.database ? s.database.split("/").pop() : ""].filter(Boolean).join(" · ");
    b.append(t, sub);
    b.addEventListener("click", async () => {
      status("Approve the request in Password Safe…");
      const r = await send({ type: "fill", entryID: s.id, database: s.database });
      if (r.status === "ok") window.close(); else status(r.message || "Not filled.", true);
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
    if (r.status !== "ok") { render([], ""); status(r.message, true); return; }
    render(r.services || [], "No matching entries.");
  }, 250);
});

async function load() {
  const r = await send({ type: "list" });
  if (r.status !== "ok") { render([], ""); status(r.message || "Password Safe isn't available.", true); return; }
  render(r.services || [], "No saved login for this site. Search to use another entry.");
}

(async () => {
  const site = await send({ type: "site" });
  if (site.status !== "ok") { status(site.message, true); $("q").disabled = true; return; }
  const host = new URL(site.origin).hostname;
  $("site").textContent = host;
  const n = $("new"); n.hidden = false; n.textContent = `New login for ${host}…`;
  n.addEventListener("click", async () => {
    status("Confirm the new login in Password Safe…");
    const r = await send({ type: "create", username: "" });
    if (r.status === "ok") window.close(); else status(r.message || "Not created.", true);
  });
  $("q").focus();
  load();
})();
