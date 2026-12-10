// AgentBroker extension — content script.
//
// Finds login fields, shows a small AgentBroker button in them and a dropdown of logins
// for this site. It never sees a password until the user has approved the fill in the
// AgentBroker app; the background worker then sends the values to this frame only.
(() => {
  const api = globalThis.browser ?? chrome;   // Firefox: browser.* (promises)
  if (window.__pwsafeLoaded) return;
  window.__pwsafeLoaded = true;

  const ICON = api.runtime.getURL("icons/icon-32.png");
  let lastField = null;      // the login field the user last focused
  let ui = null;             // { host, root, button, panel }

  // ---------- field detection ----------
  // Handles the usual cases plus: fields inside web components (open shadow roots), login
  // forms without a <form>, masked "text" password fields, autocomplete hints, and
  // two-step logins (username first, password on the next screen).

  const TEXTLIKE = new Set(["text", "email", "tel", "", "search", "url"]);
  const hint = (el) => [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label"),
                        el.getAttribute("data-testid"), el.className].join(" ").toLowerCase();

  const visible = (el) => {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 30 && r.height > 10 && cs.visibility !== "hidden" && cs.display !== "none" && cs.opacity !== "0";
  };

  /** querySelectorAll that also looks inside open shadow roots. */
  function deepAll(root, selector, out = []) {
    out.push(...root.querySelectorAll(selector));
    for (const host of root.querySelectorAll("*")) if (host.shadowRoot) deepAll(host.shadowRoot, selector, out);
    return out;
  }

  const isInput = (el) => el instanceof HTMLInputElement;
  function isPassword(el) {
    if (!isInput(el)) return false;
    if (el.type === "password") return true;
    // Some sites mask a text field themselves.
    if (!TEXTLIKE.has(el.type)) return false;
    const h = hint(el);
    return /current-password|new-password/.test(el.autocomplete) ||
      (/passw|passwd|pwd|kennwort|mot.de.passe|contrase/.test(h) && !/user|email|login.?id|forgot|reset/.test(h));
  }
  function isUserLike(el) {
    if (!isInput(el) || !TEXTLIKE.has(el.type) || isPassword(el)) return false;
    if (/\busername\b|\bemail\b/.test(el.autocomplete)) return true;
    return el.type === "email" || /user|login|e-?mail|account|identifier|signin|member/.test(hint(el));
  }

  /** The form, or failing that the nearest container holding the login fields. */
  function scopeOf(el) {
    if (el.form) return el.form;
    const f = el.closest("form");
    if (f) return f;
    for (let n = el.parentElement, i = 0; n && i < 8; n = n.parentElement, i++) {
      if (deepAll(n, "input").filter((x) => x !== el && visible(x) && (isPassword(x) || isUserLike(x))).length) return n;
    }
    return el.getRootNode() || document;
  }
  function passwordsIn(scope) { return deepAll(scope, "input").filter((x) => visible(x) && isPassword(x)); }
  function usernameFor(pw) {
    const inputs = deepAll(scopeOf(pw), "input").filter(visible);
    const byHint = inputs.find(isUserLike);
    if (byHint) return byHint;
    const i = inputs.indexOf(pw);
    for (let j = i - 1; j >= 0; j--) if (TEXTLIKE.has(inputs[j].type) && !isPassword(inputs[j])) return inputs[j];
    return null;
  }
  /** A verification-code box: autocomplete="one-time-code", or named/shaped like one. */
  function isCodeField(el) {
    if (!isInput(el) || !visible(el) || !TEXTLIKE.has(el.type) && el.type !== "number") return false;
    if (/one-time-code/.test(el.autocomplete)) return true;
    const h = hint(el);
    const named = /\botp\b|totp|2fa|mfa|one.?time|verification.?code|security.?code|auth.?code|\bcode\b|token/.test(h);
    const shaped = el.inputMode === "numeric" || (el.maxLength >= 6 && el.maxLength <= 8);
    return named && (shaped || /otp|totp|2fa|one.?time/.test(h));
  }

  function isLoginField(el) {
    if (!isInput(el) || !visible(el)) return false;
    if (isPassword(el)) return true;
    if (!TEXTLIKE.has(el.type) || el.type === "search") return false;
    // A username field: next to a password field, or clearly named as one (two-step logins).
    return isUserLike(el) || passwordsIn(scopeOf(el)).length > 0;
  }

  // ---------- filling ----------

  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    el.focus();
    el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, composed: true, key: "Unidentified" }));
    setter.call(el, value);
    // composed: reaches listeners outside a web component's shadow root.
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
    el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true, key: "Unidentified" }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  function fill(username, password) {
    let anchor = lastField && lastField.isConnected ? lastField : null;
    if (!anchor) anchor = passwordsIn(document)[0] || deepAll(document, "input").find(isLoginField);
    if (!anchor) return;
    const scope = scopeOf(anchor);
    const pws = passwordsIn(scope);
    const user = isPassword(anchor) ? usernameFor(anchor) : anchor;
    if (user && username) setValue(user, username);
    // Sign-up forms often have "password" and "confirm password": fill both.
    if (password) for (const p of (pws.length ? pws : (isPassword(anchor) ? [anchor] : []))) setValue(p, password);
    if (pws.length) pws[pws.length - 1].focus(); else if (user) user.focus();
  }

  api.runtime.onMessage.addListener((msg) => {
    if (!msg || (msg.type !== "pwsafe-fill" && msg.type !== "pwsafe-code")) return;
    if (msg.origin !== location.origin) return;     // only fill the page the user approved
    closePanel();
    filledAt = Date.now();
    if (msg.type === "pwsafe-code") fillCode(msg.code); else fill(msg.username, msg.password);
  });

  /** One box, or a row of single-digit boxes. */
  function fillCode(code) {
    const target = lastField && lastField.isConnected && isCodeField(lastField) ? lastField
      : deepAll(document, "input").find(isCodeField);
    if (!target || !code) return;
    const scope = scopeOf(target);
    const singles = deepAll(scope, "input").filter((x) => visible(x) && x.maxLength === 1);
    if (target.maxLength === 1 && singles.length >= code.length) {
      [...code].forEach((ch, i) => setValue(singles[i], ch));
    } else {
      setValue(target, code);
    }
  }

  // ---------- in-page button and dropdown (closed shadow root) ----------

  const STYLE = `
    :host { all: initial; }
    [hidden] { display: none !important; }
    .btn { position: absolute; width: 20px; height: 20px; border: 0; padding: 0; margin: 0; cursor: pointer;
           background: url("${ICON}") center / 18px no-repeat; border-radius: 5px; opacity: .85; }
    .btn:hover { opacity: 1; background-color: rgba(0,0,0,.06); }
    .panel { position: absolute; width: 310px; box-sizing: border-box; overflow: hidden;
             font: 13px/1.35 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #1d1d1f;
             background: rgba(255,255,255,.98); border: 1px solid rgba(0,0,0,.1); border-radius: 12px;
             box-shadow: 0 10px 30px rgba(0,0,0,.18), 0 1px 3px rgba(0,0,0,.08);
             -webkit-backdrop-filter: blur(20px); backdrop-filter: blur(20px); }
    .head { display: flex; align-items: center; gap: 9px; padding: 10px 12px 8px; }
    .head img { width: 22px; height: 22px; }
    .head .t { font-weight: 600; }
    .head .s { color: #86868b; font-size: 11px; }
    .list { max-height: 260px; overflow: auto; padding: 0 6px 6px; }
    .row { display: flex; align-items: center; gap: 10px; width: 100%; text-align: left; border: 0;
           background: none; color: inherit; font: inherit; padding: 6px; border-radius: 8px; cursor: pointer; }
    .row:hover, .row:focus-visible { background: rgba(0,0,0,.06); outline: none; }
    .key { flex: none; width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center;
           background: linear-gradient(#e0434f, #b3112b); color: #fff; font-size: 13px; }
    .txt { min-width: 0; }
    .dbtag { flex: none; font-size: 11px; font-weight: 600; padding: 1px 6px; border-radius: 9px;
             border: 1px solid rgba(127,127,127,.5); color: inherit; opacity: .9; max-width: 90px;
             white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .name { font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .sub { color: #86868b; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .msg { display: flex; align-items: center; gap: 8px; margin: 2px 12px 10px; padding: 8px 10px;
           border-radius: 8px; background: rgba(0,0,0,.04); color: #515154; font-size: 12px; }
    .msg.err { background: rgba(215,38,61,.09); color: #b3112b; }
    .empty { text-align: center; color: #86868b; padding: 10px 12px 14px; font-size: 12px; }
    .foot { border-top: 1px solid rgba(0,0,0,.08); padding: 6px; }
    .new { display: flex; align-items: center; gap: 8px; width: 100%; border: 0; background: none; cursor: pointer;
           color: #b3112b; font: inherit; font-weight: 500; padding: 7px 8px; border-radius: 8px; text-align: left; }
    .new:hover { background: rgba(179,17,43,.07); }
    .plus { width: 18px; height: 18px; border-radius: 50%; background: #b3112b; color: #fff; display: grid;
            place-items: center; font-size: 14px; line-height: 1; }
    .hint { color: #86868b; font-size: 11px; padding: 2px 8px 4px; }
    .spin { flex: none; width: 12px; height: 12px; border-radius: 50%; border: 2px solid rgba(0,0,0,.15);
            border-top-color: #b3112b; animation: s .8s linear infinite; }
    @keyframes s { to { transform: rotate(360deg); } }
    @media (prefers-color-scheme: dark) {
      .panel { background: rgba(40,40,42,.98); color: #f5f5f7; border-color: rgba(255,255,255,.12); }
      .row:hover, .row:focus-visible { background: rgba(255,255,255,.08); }
      .msg { background: rgba(255,255,255,.06); color: #c7c7cc; }
      .msg.err { background: rgba(255,69,58,.15); color: #ff6961; }
      .foot { border-color: rgba(255,255,255,.1); }
      .new { color: #ff6961; } .new:hover { background: rgba(255,105,97,.1); } .plus { background: #ff453a; }
      .spin { border-color: rgba(255,255,255,.2); border-top-color: #ff6961; }
    }`;

  function ensureUI() {
    if (ui && ui.host.isConnected) return ui;
    const host = document.createElement("pwsafe-ui");
    host.style.cssText = "all: initial; position: absolute; top: 0; left: 0; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style"); style.textContent = STYLE;
    const button = el("button", "btn"); button.title = "AgentBroker"; button.hidden = true;
    const panel = el("div", "panel"); panel.hidden = true;
    root.append(style, button, panel);
    document.documentElement.appendChild(host);
    ui = { host, root, button, panel };
    button.addEventListener("mousedown", (e) => e.preventDefault());   // keep focus in the field
    button.addEventListener("click", (e) => { if (e.isTrusted) togglePanel(); });
    return ui;
  }

  function place(el, node, below) {
    const r = el.getBoundingClientRect();
    const x = r.left + window.scrollX, y = r.top + window.scrollY;
    if (below) {
      const left = Math.min(x, window.scrollX + document.documentElement.clientWidth - 320);
      node.style.left = `${Math.max(window.scrollX + 8, left)}px`; node.style.top = `${y + r.height + 6}px`;
    } else { node.style.left = `${x + r.width - 26}px`; node.style.top = `${y + (r.height - 20) / 2}px`; }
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
      const none = { status: "error", message: "The AgentBroker extension didn't answer." };
      try {
        if (globalThis.browser) api.runtime.sendMessage(msg).then((r) => resolve(r || none), () => resolve(none));
        else api.runtime.sendMessage(msg, (r) => resolve(r || none));
      } catch { resolve({ status: "error", message: "The extension was updated. Reload the page." }); }
    });
  }

  /** A short, friendly line for each kind of failure. */
  function explain(r, fallback) {
    if (r.status === "locked") return r.message && !/^locked$|^not open$/.test(r.message) ? r.message : "Unlock a database in AgentBroker.";
    if (r.status === "denied") return /cancel|denied/i.test(r.message || "") ? "Not approved." : (r.message || "Not approved.");
    if (r.status === "notFound") return "That entry no longer exists.";
    return r.message || fallback;
  }

  /** Small white key on the red circle (inline SVG, so no fonts or remote images). */
  /** A small tag naming the login's database, in its colour. */
  function dbTag(s) {
    const t = el("span", "dbtag", s.databaseName || (s.database || "").split("/").pop().replace(/\.psafe3$/i, ""));
    if (s.databaseColour) { t.style.color = s.databaseColour; t.style.borderColor = s.databaseColour; }
    return t;
  }

  function keyIcon() {
    const span = el("span", "key");
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "14"); svg.setAttribute("height", "14");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("fill", "currentColor");
    path.setAttribute("d", "M7.5 14a4.5 4.5 0 1 1 4.24-6H22v4h-2v3h-3v-3h-5.26A4.5 4.5 0 0 1 7.5 14zm0-3a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z");
    svg.append(path); span.append(svg);
    return span;
  }

  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }

  function header() {
    const h = el("div", "head");
    const img = el("img"); img.src = ICON; img.alt = "";
    const t = el("div"); t.append(el("div", "t", "AgentBroker"), el("div", "s", location.hostname));
    h.append(img, t);
    return h;
  }

  function message(text, kind) {
    const m = el("div", "msg" + (kind === "err" ? " err" : ""));
    if (kind === "busy") m.append(el("span", "spin"));
    m.append(el("span", null, text));
    return m;
  }

  function footer() {
    const f = el("div", "foot");
    const n = el("button", "new");
    n.append(el("span", "plus", "+"), el("span", null, `New Login for ${location.hostname}…`));
    n.addEventListener("click", (e) => { if (e.isTrusted) create(); });
    f.append(n, el("div", "hint", "Search all entries from the AgentBroker toolbar button."));
    return f;
  }

  function render(...parts) { ui.panel.replaceChildren(header(), ...parts); }

  async function togglePanel() {
    const u = ensureUI();
    if (!u.panel.hidden) { closePanel(); return; }
    if (!lastField) return;
    place(lastField, u.panel, true);
    u.panel.hidden = false;
    render(message("Loading…", "busy"));
    codeMode = isCodeField(lastField);
    const r = await send({ type: "list" });
    if (r.status !== "ok") { render(message(explain(r, "AgentBroker isn't available."), "err")); return; }
    siteLogins = r.services || [];
    renderList(siteLogins.filter((s) => !codeMode || (s.fields || []).includes("totp")));
  }

  function renderList(services, note) {
    const list = el("div", "list");
    if (!services.length) list.append(el("div", "empty", codeMode ? "No one-time code saved for this site." : "No saved login for this site."));
    const manyDatabases = new Set(services.map((s) => s.database)).size > 1;
    for (const s of services) {
      const b = el("button", "row");
      const txt = el("div", "txt");
      txt.append(el("div", "name", s.group ? `${s.group} › ${s.name}` : s.name));
      if (s.username) txt.append(el("div", "sub", s.username));
      const icon = keyIcon();
      if (s.databaseColour) icon.style.background = s.databaseColour;
      b.append(icon, txt);
      if (manyDatabases) b.append(dbTag(s));
      b.addEventListener("click", (e) => { if (e.isTrusted) pick(s); });
      list.append(b);
    }
    render(...(note ? [note] : []), list, codeMode ? setupFooter() : footer());
    lastServices = services;
  }
  let lastServices = [];
  let siteLogins = [];   // every login for this site, with or without a one-time code

  // ---------- two-factor set-up: save the key the page shows ----------

  function setupFooter() {
    const f = el("div", "foot");
    const n = el("button", "new");
    n.append(el("span", "plus", "+"), el("span", null, "Save Two-Factor Key from This Page…"));
    n.addEventListener("click", (e) => { if (e.isTrusted) setUpFromPage(); });
    f.append(n, el("div", "hint", "On a two-factor set-up page: saves the QR code's key to this site's login."));
    return f;
  }

  // A key written out: upper-case Base32 in groups, right after "key", "secret" or "code".
  const KEY_TEXT = /\b(?:[Ss]ecret|[Kk]ey|[Cc]ode)\b[^A-Za-z0-9\n]{0,4}([A-Z2-7]{4}(?:[ \-]?[A-Z2-7]{2,8}){3,})\b/g;

  /** The setup key the page shows: an otpauth link, a QR code, or the key written out. */
  async function findSetupKey() {
    const link = document.querySelector('a[href^="otpauth:" i]');
    if (link) return link.getAttribute("href");
    const text = document.body ? document.body.innerText : "";
    const uri = text.match(/otpauth:\/\/totp\/[^\s"'<>]+/i);
    if (uri) return uri[0];
    if ("BarcodeDetector" in globalThis) {
      const detector = new BarcodeDetector({ formats: ["qr_code"] });
      const sources = deepAll(document, "img, canvas, svg").filter((n) => {
        const r = n.getBoundingClientRect(); return r.width >= 48 && r.height >= 48 && visible(n);
      });
      for (const n of sources) {
        try {
          let source = n;
          if (n instanceof SVGElement) {
            // An inline SVG QR code: draw it as an image first.
            const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(n)], { type: "image/svg+xml" }));
            source = await new Promise((resolve, reject) => { const i = new Image(); i.onload = () => resolve(i); i.onerror = reject; i.src = url; });
            URL.revokeObjectURL(url);
          }
          for (const code of await detector.detect(source)) {
            if (/^otpauth:\/\//i.test(code.rawValue)) return code.rawValue;
          }
        } catch { /* a cross-origin image, or not a picture */ }
      }
    }
    for (const m of text.matchAll(KEY_TEXT)) {
      const k = m[1].replace(/[ \-]/g, "");
      if (k.length >= 16 && /[2-7]/.test(k)) return m[1];   // random keys have digits; capitalised words don't
    }
    return null;
  }

  async function setUpFromPage() {
    renderList(lastServices, message("Looking for the QR code…", "busy"));
    const key = await findSetupKey();
    if (!key) { renderList(lastServices, message("No two-factor QR code or setup key found on this page.", "err")); return; }
    if (!siteLogins.length) { renderList(lastServices, message("There's no saved login for this site to add the key to. Save the login first.", "err")); return; }
    if (siteLogins.length === 1) { saveKey(key, siteLogins[0]); return; }
    // Several logins for this site: ask which.
    const list = el("div", "list");
    for (const s of siteLogins) {
      const b = el("button", "row");
      const txt = el("div", "txt");
      txt.append(el("div", "name", s.group ? `${s.group} › ${s.name}` : s.name));
      if (s.username) txt.append(el("div", "sub", s.username));
      b.append(keyIcon(), txt);
      b.addEventListener("click", (e) => { if (e.isTrusted) saveKey(key, s); });
      list.append(b);
    }
    render(message("Save the two-factor key to which login?"), list);
  }

  async function saveKey(key, s) {
    renderList(lastServices, message("Confirm in AgentBroker…", "busy"));
    const started = Date.now();
    const r = await send({ type: "setupTotp", entryID: s.id, database: s.database, setupKey: key });
    if (r.status === "ok" || filledAt >= started) closePanel();
    else renderList(lastServices, message(explain(r, "Key not saved."), "err"));
  }
  let codeMode = false;
  let filledAt = 0;   // when values last arrived for this frame   // the field is a verification-code box

  async function pick(s) {
    renderList(lastServices, message("Approve the request in AgentBroker…", "busy"));
    const started = Date.now();
    const r = await send({ type: codeMode ? "code" : "fill", entryID: s.id, database: s.database });
    // Filled (the values arrived) or approved: close. Firefox can lose the reply after the fill.
    if (r.status === "ok" || filledAt >= started) closePanel();
    else renderList(lastServices, message(explain(r, "Not filled."), "err"));
  }

  async function create() {
    const field = lastField && !isPassword(lastField) ? lastField : (lastField ? usernameFor(lastField) : null);
    renderList(lastServices, message("Finish the new entry in AgentBroker…", "busy"));
    const r = await send({ type: "create", username: field ? field.value : "" });
    if (r.status === "ok") closePanel();
    else renderList(lastServices, message(explain(r, "Not created."), "err"));
  }

  // ---------- events ----------

  document.addEventListener("focusin", (e) => {
    if (!e.isTrusted) return;
    const t = e.composedPath()[0];   // the real input, even inside a web component
    if (isCodeField(t) || isLoginField(t)) { lastField = t; showButton(t); }
  }, true);

  document.addEventListener("mousedown", (e) => {
    if (!ui || e.composedPath().includes(ui.host)) return;
    closePanel();
    const t = e.composedPath()[0];
    if (!isLoginField(t) && !isCodeField(t)) hideButton();
  }, true);

  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closePanel(); }, true);
  window.addEventListener("resize", () => { if (lastField && ui && !ui.button.hidden) showButton(lastField); });
})();
