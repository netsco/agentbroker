// Password Safe extension — content script.
//
// Finds login fields, shows a small Password Safe button in them and a dropdown of logins
// for this site. It never sees a password until the user has approved the fill in the
// Password Safe app; the background worker then sends the values to this frame only.
(() => {
  if (window.__pwsafeLoaded) return;
  window.__pwsafeLoaded = true;

  const ICON = chrome.runtime.getURL("icons/icon-32.png");
  let lastField = null;      // the login field the user last focused
  let ui = null;             // { host, root, button, panel }

  // ---------- field detection ----------

  const visible = (el) => {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 30 && r.height > 10 && cs.visibility !== "hidden" && cs.display !== "none";
  };
  const isPassword = (el) => el instanceof HTMLInputElement && el.type === "password";
  const isUserLike = (el) => el instanceof HTMLInputElement && ["text", "email", "tel", ""].includes(el.type) &&
    /user|login|email|mail|account|name|id/i.test([el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label")].join(" "));

  function scopeOf(el) { return el.form || el.closest("form") || document; }
  function passwordsIn(scope) { return [...scope.querySelectorAll("input[type=password]")].filter(visible); }
  function usernameFor(pw) {
    const scope = scopeOf(pw);
    const inputs = [...scope.querySelectorAll("input")].filter(visible);
    const i = inputs.indexOf(pw);
    for (let j = i - 1; j >= 0; j--) {
      const el = inputs[j];
      if (["text", "email", "tel", ""].includes(el.type)) return el;
    }
    return inputs.find(isUserLike) || null;
  }
  function isLoginField(el) {
    if (!(el instanceof HTMLInputElement) || !visible(el)) return false;
    if (isPassword(el)) return true;
    if (!["text", "email", "tel", ""].includes(el.type)) return false;
    // A username field: in a scope with a password field, or clearly named as one
    // (two-step logins show the password later).
    return passwordsIn(scopeOf(el)).length > 0 || /user|login|email/i.test([el.name, el.id, el.autocomplete].join(" "));
  }

  // ---------- filling ----------

  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(username, password) {
    let anchor = lastField && lastField.isConnected ? lastField : null;
    if (!anchor) anchor = passwordsIn(document)[0] || [...document.querySelectorAll("input")].find(isLoginField);
    if (!anchor) return;
    const scope = scopeOf(anchor);
    const pws = passwordsIn(scope);
    const pw = isPassword(anchor) ? anchor : pws[0];
    const user = isPassword(anchor) ? usernameFor(anchor) : anchor;
    if (user && username) setValue(user, username);
    // New-account forms often have "password" and "confirm password": fill both.
    if (password) for (const p of (pws.length ? pws : (pw ? [pw] : []))) setValue(p, password);
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg || msg.type !== "pwsafe-fill") return;
    if (msg.origin !== location.origin) return;     // only fill the page the user approved
    closePanel();
    fill(msg.username, msg.password);
  });

  // ---------- in-page button and dropdown (closed shadow root) ----------

  function ensureUI() {
    if (ui && ui.host.isConnected) return ui;
    const host = document.createElement("pwsafe-ui");
    host.style.cssText = "all: initial; position: absolute; top: 0; left: 0; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        :host { all: initial; }
        .btn { position: absolute; width: 20px; height: 20px; border: 0; padding: 0; margin: 0; cursor: pointer;
               background: url("${ICON}") center / 18px no-repeat; border-radius: 5px; opacity: .85; }
        .btn:hover { opacity: 1; background-color: rgba(0,0,0,.06); }
        .panel { position: absolute; width: 300px; max-height: 340px; overflow: auto; box-sizing: border-box;
                 font: 13px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #1d1d1f;
                 background: #fff; border: 1px solid rgba(0,0,0,.12); border-radius: 10px;
                 box-shadow: 0 8px 28px rgba(0,0,0,.18); padding: 6px; }
        @media (prefers-color-scheme: dark) {
          .panel { background: #2c2c2e; color: #f5f5f7; border-color: rgba(255,255,255,.14); }
          .row:hover, .new:hover { background: rgba(255,255,255,.08); }
          .sub, .note { color: #a1a1a6; }
        }
        .head { display: flex; align-items: center; gap: 8px; padding: 6px 8px 8px; font-weight: 600; }
        .head img { width: 18px; height: 18px; }
        .row, .new { display: block; width: 100%; text-align: left; border: 0; background: none; color: inherit;
                     font: inherit; padding: 7px 8px; border-radius: 6px; cursor: pointer; }
        .row:hover, .new:hover { background: rgba(0,0,0,.06); }
        .sub { color: #6e6e73; font-size: 11px; margin-top: 1px; }
        .note { color: #6e6e73; font-size: 12px; padding: 6px 8px; }
        .err { color: #c0392b; }
        hr { border: 0; border-top: 1px solid rgba(127,127,127,.25); margin: 4px 0; }
      </style>
      <button class="btn" title="Password Safe" hidden></button>
      <div class="panel" hidden></div>`;
    document.documentElement.appendChild(host);
    ui = { host, root, button: root.querySelector(".btn"), panel: root.querySelector(".panel") };
    ui.button.addEventListener("mousedown", (e) => e.preventDefault());   // keep focus in the field
    ui.button.addEventListener("click", (e) => { if (e.isTrusted) togglePanel(); });
    return ui;
  }

  function place(el, node, below) {
    const r = el.getBoundingClientRect();
    const x = r.left + window.scrollX, y = r.top + window.scrollY;
    if (below) { node.style.left = `${x}px`; node.style.top = `${y + r.height + 4}px`; }
    else { node.style.left = `${x + r.width - 26}px`; node.style.top = `${y + (r.height - 20) / 2}px`; }
  }

  function showButton(el) {
    const u = ensureUI();
    place(el, u.button, false);
    u.button.hidden = false;
  }
  function hideButton() { if (ui) ui.button.hidden = true; }
  function closePanel() { if (ui) ui.panel.hidden = true; }

  function send(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => resolve(r || { status: "error", message: "No answer from the extension." })); }
      catch { resolve({ status: "error", message: "The extension was reloaded. Refresh the page." }); }
    });
  }

  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }

  async function togglePanel() {
    const u = ensureUI();
    if (!u.panel.hidden) { closePanel(); return; }
    if (!lastField) return;
    place(lastField, u.panel, true);
    u.panel.hidden = false;
    renderStatus("Asking Password Safe…");
    const r = await send({ type: "list" });
    if (r.status !== "ok") { renderStatus(r.message || "Password Safe isn't available.", true); return; }
    renderList(r.services || []);
  }

  function header() {
    const h = el("div", "head");
    const img = el("img"); img.src = ICON; h.append(img, el("span", null, "Password Safe"));
    return h;
  }

  function renderStatus(text, isError) {
    const p = ui.panel; p.replaceChildren(header(), el("div", "note" + (isError ? " err" : ""), text));
  }

  function renderList(services) {
    const p = ui.panel;
    p.replaceChildren(header());
    if (!services.length) p.append(el("div", "note", "No saved login for this site."));
    for (const s of services) {
      const b = el("button", "row");
      b.append(el("div", null, s.group ? `${s.group} › ${s.name}` : s.name));
      const db = s.database ? s.database.split("/").pop() : "";
      b.append(el("div", "sub", [s.username, db].filter(Boolean).join(" · ")));
      b.addEventListener("click", (e) => { if (e.isTrusted) pick(s); });
      p.append(b);
    }
    p.append(el("hr"));
    const n = el("button", "new", `New login for ${location.hostname}…`);
    n.addEventListener("click", (e) => { if (e.isTrusted) create(); });
    p.append(n, el("div", "note", "To search all entries, click the Password Safe toolbar button."));
  }

  async function pick(s) {
    renderStatus("Approve the request in Password Safe…");
    const r = await send({ type: "fill", entryID: s.id, database: s.database });
    if (r.status === "ok") closePanel();
    else renderStatus(r.message || "Not filled.", true);
  }

  async function create() {
    const field = lastField && !isPassword(lastField) ? lastField : (lastField ? usernameFor(lastField) : null);
    renderStatus("Confirm the new login in Password Safe…");
    const r = await send({ type: "create", username: field ? field.value : "" });
    if (r.status === "ok") closePanel();
    else renderStatus(r.message || "Not created.", true);
  }

  // ---------- events ----------

  document.addEventListener("focusin", (e) => {
    if (!e.isTrusted) return;
    const t = e.target;
    if (isLoginField(t)) { lastField = t; showButton(t); }
  }, true);

  document.addEventListener("mousedown", (e) => {
    if (!ui || e.composedPath().includes(ui.host)) return;
    closePanel();
    if (!isLoginField(e.target)) hideButton();
  }, true);

  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closePanel(); }, true);
  window.addEventListener("resize", () => { if (lastField && ui && !ui.button.hidden) showButton(lastField); });
})();
