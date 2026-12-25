declare const __BOUNCER_SITE__: string;

const statusEl = document.getElementById("status")!;
const api = document.getElementById("api") as HTMLInputElement;

async function init() {
  const stored = await chrome.storage.sync.get({ apiBase: __BOUNCER_SITE__ });
  const base = String(stored.apiBase).replace(/\/$/, "");
  api.value = base;
  (document.getElementById("train") as HTMLAnchorElement).href = `${base}/train`;
  (document.getElementById("check") as HTMLAnchorElement).href = `${base}/playground`;

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined) return;
  const key = `verdict:${tab.id}`;
  const v = (await chrome.storage.session.get(key))[key] as { grade: string; headline: string } | undefined;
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

export {};
