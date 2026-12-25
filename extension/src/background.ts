import { parseOAuthUrl, sanitizeOAuthUrl } from "../../src/core";

/**
 * Bouncer background worker.
 *
 * Why it exists: providers often redirect the browser several times between the
 * moment a website starts a sign-in and the moment the consent screen is drawn.
 * By then the page address may no longer show which permissions were asked for.
 * The worker notes the original request for each tab (sanitised: no state, no
 * login hint, no secrets) and which site started it, and hands that to the
 * content script when the consent screen appears.
 *
 * It observes requests only to the sign-in hosts listed in the manifest. It
 * cannot see any other browsing.
 */

interface TabContext {
  url: string;
  initiatorHost?: string;
  /** The navigation that carried the request, so its own redirects are recognised. */
  requestId: string;
  at: number;
}

const TTL_MS = 15 * 60_000;
const key = (tabId: number) => `tab:${tabId}`;

function hostOf(origin: string | undefined): string | undefined {
  if (!origin || origin === "null") return undefined;
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

/** Hosts that belong to a sign-in provider (or to the demo provider). */
const PROVIDER_HOST =
  /(^|\.)(google\.com|microsoftonline\.com|microsoft\.com|live\.com|windows\.net|github\.com|discord\.com|slack\.com)$|^(localhost|127\.0\.0\.1|bouncer-guard\.vercel\.app)$/;

/**
 * Per-tab notes. Kept in memory because the hops of one sign-in arrive within
 * milliseconds of each other, faster than asynchronous storage can be read back.
 * Mirrored to session storage so a restarted worker can still answer the page.
 */
const notes = new Map<number, TabContext>();

function remember(tabId: number, ctx: TabContext) {
  notes.set(tabId, ctx);
  void chrome.storage.session.set({ [key(tabId)]: ctx });
}

function forget(tabId: number) {
  notes.delete(tabId);
  void chrome.storage.session.remove(key(tabId));
}

async function recall(tabId: number): Promise<TabContext | undefined> {
  const ctx = notes.get(tabId) ?? ((await chrome.storage.session.get(key(tabId)))[key(tabId)] as TabContext | undefined);
  return ctx && Date.now() - ctx.at < TTL_MS ? ctx : undefined;
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0 || details.type !== "main_frame") return undefined;
    const tabId = details.tabId;
    const initiatorHost = hostOf(details.initiator);
    const url = parseOAuthUrl(details.url) ? sanitizeOAuthUrl(details.url) : null;
    const prev = notes.get(tabId);
    const fresh = prev && Date.now() - prev.at < TTL_MS ? prev : undefined;
    const sameNavigation = fresh?.requestId === details.requestId;
    const providerStep = Boolean(initiatorHost && PROVIDER_HOST.test(initiatorHost));

    if (!url) {
      // Not a permission request. Keep the note only while the tab is still inside
      // the same sign-in: a redirect of the same navigation, or a next step that the
      // provider's own page started. Anything else (a typed address, a bookmark, a
      // link from another site) ends the flow, so a stale note can never be shown.
      if (!sameNavigation && !providerStep) forget(tabId);
      return undefined;
    }

    const parsed = parseOAuthUrl(url)!;
    // Providers pass the browser through several addresses during one sign-in, and
    // the later ones (Google's consent and error pages, for example) still name the
    // app but no longer list the permissions. When this request continues the noted
    // one, keep the original, which has the full permission list and the real
    // initiator.
    const prevParsed = fresh ? parseOAuthUrl(fresh.url) : null;
    // A brand-new request always lists its permissions, so an address for the same
    // app that lists none is a later page of the sign-in already noted, however the
    // browser got there.
    const sameFlow =
      prevParsed !== null &&
      (sameNavigation || providerStep || parsed.scopes.length === 0) &&
      prevParsed.provider === parsed.provider &&
      (parsed.flow === "device" ? prevParsed.flow === "device" : prevParsed.clientId === parsed.clientId);

    remember(
      tabId,
      sameFlow && prevParsed!.scopes.length >= parsed.scopes.length
        ? { ...fresh!, requestId: details.requestId, at: Date.now() }
        : { url, initiatorHost, requestId: details.requestId, at: Date.now() },
    );
    return undefined;
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
);

chrome.tabs.onRemoved.addListener((tabId) => {
  forget(tabId);
  void chrome.storage.session.remove(`verdict:${tabId}`);
});

declare const __BOUNCER_SITE__: string;
const DEFAULT_API = __BOUNCER_SITE__;

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only this extension's own content scripts may talk to the worker.
  if (sender.id !== chrome.runtime.id) return;
  const tabId = sender.tab?.id;

  if (msg?.type === "context" && tabId !== undefined) {
    void recall(tabId).then((ctx) => sendResponse(ctx ? { url: ctx.url, initiatorHost: ctx.initiatorHost } : null));
    return true;
  }

  if (msg?.type === "verdict" && tabId !== undefined) {
    const colors: Record<string, string> = { allow: "#0a6f45", caution: "#8f5600", danger: "#b81a0c", block: "#b81a0c" };
    void chrome.action.setBadgeText({ tabId, text: String(msg.grade ?? "") });
    void chrome.action.setBadgeBackgroundColor({ tabId, color: colors[msg.verdict] ?? "#15140e" });
    void chrome.storage.session.set({ [`verdict:${tabId}`]: { grade: msg.grade, verdict: msg.verdict, headline: msg.headline } });
    return;
  }

  if (msg?.type === "investigate") {
    void chrome.storage.sync
      .get({ apiBase: DEFAULT_API })
      .then(({ apiBase }) =>
        fetch(`${String(apiBase).replace(/\/$/, "")}/api/investigate`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(msg.payload),
        }),
      )
      .then(async (res) => {
        const data = await res.json();
        sendResponse(res.ok ? { ok: true, data } : { ok: false, error: data?.error ?? "Deep check failed." });
      })
      .catch(() => sendResponse({ ok: false, error: "The deep-check service could not be reached." }));
    return true;
  }

  if (msg?.type === "site") {
    void chrome.storage.sync.get({ apiBase: DEFAULT_API }).then(({ apiBase }) => sendResponse(String(apiBase).replace(/\/$/, "")));
    return true;
  }
});
