"use strict";
(() => {
  // extension/src/popup.ts
  var statusEl = document.getElementById("status");
  var api = document.getElementById("api");
  async function init() {
    const stored = await chrome.storage.sync.get({ apiBase: "https://bouncer-guard.vercel.app" });
    const base = String(stored.apiBase).replace(/\/$/, "");
    api.value = base;
    document.getElementById("train").href = `${base}/train`;
    document.getElementById("check").href = `${base}/playground`;
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === void 0) return;
    const key = `verdict:${tab.id}`;
    const v = (await chrome.storage.session.get(key))[key];
    if (v) {
      statusEl.textContent = "";
      const b = document.createElement("b");
      b.textContent = v.grade;
      statusEl.append(b, v.headline);
    }
  }
  api.addEventListener("change", () => {
    const value = api.value.trim().replace(/\/$/, "");
    if (/^https?:\/\//.test(value)) void chrome.storage.sync.set({ apiBase: value });
  });
  void init();
})();
