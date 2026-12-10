// AgentBroker extension — background service worker.
//
// The only part that talks to AgentBroker (through the native host). The site a request
// is for always comes from the browser (sender.origin / the active tab), never from what a
// page or content script says, and filled values go back only to the frame that asked.

const api = globalThis.browser ?? chrome;   // Firefox: browser.* (promises)
const HOST = "app.agentbroker.browser";
let nextID = 1;

/** One request to AgentBroker over a native port (kept open while the user approves). */
function ask(message) {
  return new Promise((resolve) => {
    let port;
    try {
      port = api.runtime.connectNative(HOST);
    } catch (e) {
      resolve({ status: "error", message: "AgentBroker isn't set up for this browser. Open AgentBroker › Manage › Browser Extension…" });
      return;
    }
    const id = nextID++;
    let done = false;
    port.onMessage.addListener((reply) => {
      if (reply && reply.id === id) { done = true; port.disconnect(); resolve(reply); }
    });
    port.onDisconnect.addListener(() => {
      if (done) return;
      const err = api.runtime.lastError && api.runtime.lastError.message;
      resolve({ status: "error", message: err && /not found|forbidden/i.test(err)
        ? "AgentBroker isn't set up for this browser. Open AgentBroker › Manage › Browser Extension…"
        : "AgentBroker didn't answer. Is it running?" });
    });
    port.postMessage({ ...message, id });
  });
}

function originOf(url) {
  try { const u = new URL(url); return /^https?:$/.test(u.protocol) ? u.origin : null; } catch { return null; }
}

/** Sends filled values to exactly one frame, which re-checks its own origin before filling. */
async function deliver(tabId, frameId, origin, values) {
  const msg = values.code != null
    ? { type: "pwsafe-code", origin, code: values.code }
    : { type: "pwsafe-fill", origin, username: values.username, password: values.password };
  try { await api.tabs.sendMessage(tabId, msg, { frameId }); } catch { /* the page went away */ }
}

async function handle(msg, tabId, frameId, origin) {
  switch (msg.type) {
    case "list":
      return ask({ op: "list", origin });
    case "search":
      return ask({ op: "search", origin, query: String(msg.query || "") });
    case "fill": {
      const r = await ask({ op: "fill", origin, entryID: String(msg.entryID || ""), database: msg.database || null });
      if (r.status === "ok" && r.values) { await deliver(tabId, frameId, origin, r.values); return { status: "ok" }; }
      return r;
    }
    case "code": {
      const r = await ask({ op: "code", origin, entryID: String(msg.entryID || ""), database: msg.database || null });
      if (r.status === "ok" && r.values) { await deliver(tabId, frameId, origin, r.values); return { status: "ok" }; }
      return r;
    }
    case "setupTotp": {
      // A two-factor setup key from the page, saved to the chosen login once the user confirms
      // in AgentBroker; the reply's first code goes back to finish the set-up.
      const r = await ask({ op: "setupTotp", origin, entryID: String(msg.entryID || ""), database: msg.database || null,
                            setupKey: String(msg.setupKey || "").slice(0, 2048) });
      if (r.status === "ok" && r.values) { await deliver(tabId, frameId, origin, r.values); return { status: "ok" }; }
      return r;
    }
    case "create": {
      const r = await ask({ op: "create", origin, username: String(msg.username || "") });
      if (r.status === "ok" && r.values) { await deliver(tabId, frameId, origin, r.values); return { status: "ok" }; }
      return r;
    }
    default:
      return { status: "error", message: "unknown request" };
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return false;
  if (sender.id !== api.runtime.id) return false;
  let tabId, frameId, origin;
  if (sender.tab) {
    // From a content script: the browser tells us which page and frame it is.
    tabId = sender.tab.id; frameId = sender.frameId ?? 0; origin = sender.origin || originOf(sender.url);
  } else if (msg.fromPopup) {
    // From the toolbar popup: act on the active tab's top frame.
    api.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
      const o = tab && originOf(tab.url);
      if (!o) { sendResponse({ status: "error", message: "AgentBroker only fills logins on web pages." }); return; }
      if (msg.type === "site") { sendResponse({ status: "ok", origin: o }); return; }
      handle(msg, tab.id, 0, o).then(sendResponse);
    });
    return true;
  } else {
    return false;
  }
  if (!origin) { sendResponse({ status: "error", message: "AgentBroker only fills logins on web pages." }); return false; }
  handle(msg, tabId, frameId, origin).then(sendResponse);
  return true;   // keep the channel open for the async reply
});
