import { analyze, parseOAuthUrl, sanitizeOAuthUrl, type Report, type Verdict } from "../../src/core";
import { demoHints } from "../../src/core/demo";
import { STYLES } from "./styles";

/**
 * Bouncer content script. Runs only on the sign-in pages named in the manifest.
 *
 * It never changes the provider's page and never reads form fields. It reads
 * the request from the address (or from the background worker's sanitised
 * note of it), the app's display name from the visible text, and draws its own
 * panel inside a closed shadow root so the page cannot restyle or read it.
 */

declare const __BOUNCER_SITE__: string;
/** "closed" in shipped builds. Test builds use "open" so the test can inspect the panel. */
declare const __BOUNCER_SHADOW__: ShadowRootMode;

interface TabContext {
  url: string;
  initiatorHost?: string;
}
interface AiVerdict {
  summary: string;
  whoIsBehind: string;
  redFlags: string[];
  recommendation: "allow" | "caution" | "deny";
  confidence: string;
}
interface Investigation {
  facts: { registeredOn?: string; domainAgeDays?: number; reachable: boolean; title?: string; notes: string[] };
  evidence: { domainAgeDays?: number };
  ai: AiVerdict | null;
  aiNote?: string;
}

const STAMP: Record<Verdict, string> = {
  allow: "OK to allow",
  caution: "Think first",
  danger: "High risk",
  block: "Don't allow",
};

const state = {
  href: "",
  key: "",
  collapsed: false,
  selfInitiated: false,
  /** The person told us someone else gave them the code. */
  strangerCode: false,
  investigation: null as Investigation | null,
  investigating: false,
  investigateError: "" as string,
  initiatorHost: undefined as string | undefined,
  site: __BOUNCER_SITE__,
};

// ── DOM helpers ──────────────────────────────────────────────────────────────
type Child = Node | string | null | undefined | false;
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | (() => void)> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v === "function") node.addEventListener(k, v);
    else if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c) node.append(c);
  return node;
}

let host: HTMLElement | null = null;
let root: ShadowRoot | null = null;

function mount(): ShadowRoot {
  if (root && host?.isConnected) return root;
  host = document.createElement("div");
  host.id = "bouncer-extension-root";
  host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none;";
  root = host.attachShadow({ mode: __BOUNCER_SHADOW__ });
  root.append(el("style", {}, STYLES));
  document.documentElement.append(host);
  document.documentElement.setAttribute("data-bouncer-active", "1");
  return root;
}

function unmount() {
  host?.remove();
  host = null;
  root = null;
  document.documentElement.removeAttribute("data-bouncer-active");
  state.key = "";
}

// ── Reading the page ─────────────────────────────────────────────────────────
const NAME_PATTERNS: RegExp[] = [
  /(?:^|\n)\s*([^\n]{2,80}?) wants (?:additional )?access to your Google Account/i,
  /(?:^|\n)\s*to continue to ([^\n]{2,80})/i,
  /(?:^|\n)\s*([^\n]{2,80}?) by [^\n]{1,80}\s+wants to access your/i,
  /(?:^|\n)\s*Authorize ([^\n]{2,80})/i,
  /(?:^|\n)\s*([^\n]{2,80}?)\s+wants to access your Discord account/i,
  /(?:^|\n)\s*([^\n]{2,80}?) is requesting permission to access/i,
  /Permissions requested\s*\n+\s*([^\n]{2,80})/i,
];

function appNameFromPage(): string | undefined {
  const marked = document.querySelector("[data-bouncer-app]")?.textContent?.trim();
  if (marked) return marked.slice(0, 80);
  const text = document.body?.innerText ?? "";
  for (const re of NAME_PATTERNS) {
    const m = re.exec(text);
    const name = m?.[1]?.trim();
    if (name && !/^(an? |the )?(external )?application$/i.test(name)) return name.slice(0, 80);
  }
  return undefined;
}

function providerSaysUnverified(): boolean {
  const text = document.body?.innerText ?? "";
  return /hasn.t verified this app|this app isn.t verified|\bunverified\b/i.test(text);
}

/** "quickpdf-tools.web.app" → "quickpdf tools": a hint about what the sending site is. */
function hostWords(h: string | undefined): string {
  if (!h) return "";
  return h
    .split(".")
    .slice(0, -1)
    .join(" ")
    .replace(/[^a-z]+/gi, " ")
    .replace(/\b(www|app|web|api|auth|login|pages|vercel|netlify|herokuapp|onrender)\b/gi, " ")
    .trim();
}

/** Is this page plausibly part of the sign-in flow the worker noted for this tab? */
function withinFlow(): boolean {
  const p = location.pathname;
  const h = location.hostname;
  if (h === "accounts.google.com") return /^\/(signin\/oauth|o\/oauth2|v3\/signin|AccountChooser|signin\/v2)/.test(p);
  if (h === "github.com") return /^\/login\/(oauth|device)/.test(p) || p === "/login" || p === "/sessions/two-factor";
  if (/discord/.test(h)) return /oauth2|activate|login/.test(p);
  if (/slack\.com$/.test(h)) return /oauth|openid|signin/.test(p);
  return true; // Microsoft sign-in hosts serve nothing but sign-in.
}

async function tabContext(): Promise<TabContext | null> {
  try {
    return (await chrome.runtime.sendMessage({ type: "context" })) ?? null;
  } catch {
    return null;
  }
}

// ── Main ─────────────────────────────────────────────────────────────────────
async function run() {
  const here = location.href;
  const hereParsed = parseOAuthUrl(here);
  const ctx = await tabContext();
  const ctxParsed = ctx ? parseOAuthUrl(ctx.url) : null;

  let url: string | null = hereParsed ? sanitizeOAuthUrl(here) : null;
  if (ctx && ctxParsed && withinFlow()) {
    const weaker =
      !hereParsed ||
      (hereParsed.provider === ctxParsed.provider &&
        hereParsed.flow !== "device" &&
        hereParsed.scopes.length < ctxParsed.scopes.length);
    if (weaker) url = ctx.url;
  }
  if (!url) {
    unmount();
    return;
  }

  const req = parseOAuthUrl(url)!;
  const hints = req.demo ? demoHints(here) : {};
  const appName = hints.appName ?? appNameFromPage();
  const initiatorHost = hints.initiatorHost ?? ctx?.initiatorHost;
  const purposeText = hints.purposeText ?? hostWords(initiatorHost);
  state.initiatorHost = initiatorHost;

  const report = analyze({
    url,
    appName,
    purposeText,
    initiatorHost,
    selfInitiated: state.selfInitiated,
    evidence: {
      domainAgeDays: state.investigation?.evidence.domainAgeDays,
      unverifiedPublisher: req.demo ? undefined : providerSaysUnverified() || undefined,
    },
  });
  if (!report) {
    unmount();
    return;
  }

  const key = JSON.stringify([url, appName, state.selfInitiated, state.strangerCode, state.collapsed, state.investigating, state.investigateError, Boolean(state.investigation)]);
  if (key === state.key && host?.isConnected) return;
  state.key = key;

  void chrome.runtime.sendMessage({ type: "verdict", grade: report.grade, verdict: report.verdict, headline: report.headline }).catch(() => {});
  render(report, url);
}

function rerender() {
  state.key = "";
  void run();
}

// ── Rendering ────────────────────────────────────────────────────────────────
function pips(sev: number): HTMLElement {
  return el("span", { class: "pips", "data-sev": String(sev) }, el("i"), el("i"), el("i"), el("i"));
}

function section(title: string, ...children: Child[]): HTMLElement {
  return el("section", { class: "sec" }, el("h3", { class: "sec-title" }, title), ...children);
}

function render(r: Report, url: string) {
  const shadow = mount();
  shadow.querySelectorAll(".panel, .pill, .gate").forEach((n) => n.remove());

  const isDevice = r.request.flow === "device";

  // Device-code pages get a full-page question before anything can be typed.
  if (isDevice && !state.selfInitiated) {
    shadow.append(state.strangerCode ? gateStop(r) : gateAsk(r));
    return;
  }

  if (state.collapsed) {
    shadow.append(
      el(
        "button",
        {
          class: "pill",
          "data-verdict": r.verdict,
          click: () => {
            state.collapsed = false;
            rerender();
          },
        },
        el("b", {}, r.grade),
        `Bouncer · ${STAMP[r.verdict]}`,
      ),
    );
    return;
  }

  const panel = el("aside", { class: "panel", "data-verdict": r.verdict, role: "complementary", "aria-label": "Bouncer report" });

  panel.append(
    el(
      "header",
      { class: "bar" },
      el("span", {}, "Bouncer · door slip"),
      el("span", { class: "bar-right" }, `${r.request.providerName}${r.request.demo ? " · demo" : ""}`),
      el(
        "button",
        {
          class: "x",
          title: "Minimise",
          click: () => {
            state.collapsed = true;
            rerender();
          },
        },
        "–",
      ),
    ),
  );

  // Verdict
  const meter = el("div", { class: "meter" }, el("i", { style: `width:${Math.max(3, r.score)}%` }));
  panel.append(
    el(
      "section",
      { class: "sec verdict" },
      el(
        "div",
        { class: "row" },
        el("div", { class: "grade" }, r.grade),
        el(
          "div",
          { class: "grow" },
          el("h2", { class: "headline" }, r.headline),
          el("div", { class: "meter-row" }, meter, el("span", { class: "mono small" }, `RISK ${r.score}/100`)),
        ),
      ),
      el("div", { class: "stamp-row" }, el("span", { class: "stamp" }, STAMP[r.verdict])),
    ),
  );

  // Identity
  if (!isDevice) {
    panel.append(
      section(
        "Who really gets access",
        r.appName
          ? el("p", { class: "line" }, "Calls itself ", el("b", {}, `“${r.appName}”`), el("span", { class: "fog" }, " — a name anyone can type"))
          : null,
        el(
          "p",
          { class: "line" },
          "Access is delivered to ",
          el("span", { class: "dest" }, r.destination.host ?? "—"),
        ),
        el("p", { class: "note" }, r.destination.note),
        r.category.method !== "none" ? el("p", { class: "note" }, `Looks like ${r.category.label}.`) : null,
      ),
    );
  }

  // Permissions
  if (r.scopes.length) {
    const list = el("ul", { class: "list" });
    const sorted = [...r.scopes].sort((a, b) => b.severity - a.severity);
    sorted.slice(0, 5).forEach((s) => {
      list.append(
        el(
          "li",
          {},
          pips(s.severity),
          el(
            "div",
            {},
            el(
              "p",
              { class: "strong" },
              s.title,
              r.category.method !== "none" && s.expectation === "unexpected" && s.severity >= 2
                ? el("span", { class: "tag bad" }, "does not fit")
                : null,
            ),
            s.abuse ? el("p", { class: "note" }, s.abuse) : null,
          ),
        ),
      );
    });
    panel.append(
      section(
        `What it could do · ${r.scopes.length}`,
        list,
        sorted.length > 5 ? el("p", { class: "mono small fog" }, `+ ${sorted.length - 5} more`) : null,
      ),
    );
  }

  // Findings
  const findings = r.findings.filter((f) => f.points !== 0 || f.kind !== "trust");
  if (findings.length) {
    const list = el("ul", { class: "list" });
    findings.slice(0, 4).forEach((f) => {
      list.append(el("li", {}, pips(f.severity), el("div", {}, el("p", { class: "strong" }, f.title), el("p", { class: "note" }, f.detail))));
    });
    panel.append(section("Why Bouncer says so", list));
  }

  // Blast radius
  if (r.blast.length && r.verdict !== "allow") {
    const p = r.blast[0];
    const ol = el("ol", { class: "steps" });
    p.steps.forEach((s) => ol.append(el("li", {}, s)));
    panel.append(section("If this goes wrong · the first hour", el("p", { class: "strong" }, p.title), ol));
  }

  // Deep check
  if (!isDevice && r.destination.host && r.destination.kind !== "local" && r.destination.kind !== "ip") {
    const inv = state.investigation;
    const box = section("Deep check · AI investigator");
    if (inv) {
      const f = inv.facts;
      box.append(
        el(
          "p",
          { class: "line" },
          f.registeredOn ? `Website registered ${f.registeredOn} (${f.domainAgeDays} days ago). ` : "No registration record found. ",
          f.reachable ? (f.title ? `It calls itself “${f.title}”.` : "A website answers there.") : "No website answers there.",
        ),
      );
      if (inv.ai) {
        box.append(
          el("p", { class: "strong" }, inv.ai.summary),
          el("p", { class: "note" }, inv.ai.whoIsBehind),
          ...inv.ai.redFlags.slice(0, 3).map((x) => el("p", { class: "note flag" }, `▲ ${x}`)),
        );
      } else if (inv.aiNote) {
        box.append(el("p", { class: "note" }, inv.aiNote));
      }
    } else {
      box.append(
        el(
          "p",
          { class: "note" },
          "Looks up the destination website's age and asks an AI model whether the app's purpose justifies these permissions. Sends only the destination address, the app name and the permission list.",
        ),
        el(
          "button",
          { class: "btn", click: () => void investigate(r) },
          state.investigating ? "Investigating…" : `Investigate ${r.destination.host}`,
        ),
      );
      if (state.investigateError) box.append(el("p", { class: "note flag" }, state.investigateError));
    }
    panel.append(box);
  }

  // Advice
  const advice = el("ul", { class: "advice" });
  r.advice.forEach((a) => advice.append(el("li", {}, a)));
  panel.append(section("What to do now", advice));

  panel.append(
    el(
      "footer",
      { class: "foot" },
      el("a", { href: fullReportLink(r, url), target: "_blank", rel: "noopener noreferrer" }, "Full report ↗"),
      el("span", { class: "fog" }, "Analysed on this device"),
    ),
  );

  shadow.append(panel);
}

/** Link to the full report: the sanitised request plus the app name and the sending site. */
function fullReportLink(r: Report, url: string): string {
  const q = new URLSearchParams({ url });
  if (r.appName) q.set("app", r.appName);
  if (state.initiatorHost) q.set("from", state.initiatorHost);
  return `${state.site}/playground?${q.toString()}`;
}

function gateAsk(r: Report): HTMLElement {
  const from = r.findings.find((f) => f.id === "device-web-lure");
  return el(
    "div",
    { class: "gate", role: "alertdialog", "aria-label": "Bouncer device code check" },
    el(
      "div",
      { class: "gate-card" },
      el("div", { class: "tape" }),
      el(
        "div",
        { class: "gate-body" },
        el("p", { class: "kicker" }, `Bouncer · ${r.request.providerName} device sign-in`),
        el("h2", { class: "gate-title" }, "Stop. Whose code is this?"),
        el(
          "p",
          { class: "gate-text" },
          "Typing a code on this page signs in whichever device asked for it. This page is genuine, and that is the trick: if someone else gave you the code, the device is theirs, and your password and MFA will not stop them.",
        ),
        from ? el("p", { class: "gate-text flag" }, `${from.title}. ${from.detail}`) : null,
        el(
          "div",
          { class: "gate-actions" },
          el(
            "button",
            {
              class: "btn big deny",
              click: () => {
                state.strangerCode = true;
                rerender();
              },
            },
            "Someone gave it to me",
          ),
          el(
            "button",
            {
              class: "btn big ghost",
              click: () => {
                state.selfInitiated = true;
                rerender();
              },
            },
            "I created it myself, just now",
          ),
        ),
        el("p", { class: "gate-foot" }, "An email, a chat message, a phone call, a website: all of these count as someone else."),
      ),
    ),
  );
}

function gateStop(r: Report): HTMLElement {
  const steps = el("ol", { class: "steps light" });
  (r.blast[0]?.steps ?? []).forEach((s) => steps.append(el("li", {}, s)));
  return el(
    "div",
    { class: "gate", role: "alertdialog" },
    el(
      "div",
      { class: "gate-card" },
      el("div", { class: "tape" }),
      el(
        "div",
        { class: "gate-body" },
        el("p", { class: "kicker" }, "Bouncer"),
        el("h2", { class: "gate-title red" }, "Do not enter it."),
        el("p", { class: "gate-text" }, "This is device-code phishing. Here is what the sender is doing:"),
        steps,
        el(
          "div",
          { class: "gate-actions" },
          el(
            "button",
            {
              class: "btn big",
              click: () => {
                if (history.length > 1) history.back();
                else location.href = "about:blank";
              },
            },
            "Leave this page",
          ),
          el(
            "button",
            {
              class: "btn big ghost",
              click: () => {
                state.strangerCode = false;
                rerender();
              },
            },
            "Go back",
          ),
        ),
        el("p", { class: "gate-foot" }, "Tell the person or team the message claimed to be from, using a channel you already trust."),
      ),
    ),
  );
}

async function investigate(r: Report) {
  if (state.investigating || !r.destination.host) return;
  state.investigating = true;
  state.investigateError = "";
  rerender();
  try {
    const res = await chrome.runtime.sendMessage({
      type: "investigate",
      payload: {
        providerName: r.request.providerName,
        host: r.destination.host,
        appName: r.appName,
        categoryLabel: r.category.method === "none" ? undefined : r.category.label,
        scopes: r.scopes.map((s) => ({ title: s.title, severity: s.severity })),
      },
    });
    if (res?.ok) state.investigation = res.data as Investigation;
    else state.investigateError = res?.error ?? "Deep check failed.";
  } catch {
    state.investigateError = "Deep check failed.";
  }
  state.investigating = false;
  rerender();
}

// ── Boot ─────────────────────────────────────────────────────────────────────
async function boot() {
  try {
    const site = await chrome.runtime.sendMessage({ type: "site" });
    if (typeof site === "string" && site) state.site = site;
  } catch {
    /* keep the built-in default */
  }
  state.href = location.href;
  await run();
  // App names are often drawn a moment after load.
  setTimeout(() => void run(), 900);
  setTimeout(() => void run(), 2600);
  // Sign-in pages change address without reloading.
  setInterval(() => {
    if (location.href !== state.href) {
      state.href = location.href;
      state.selfInitiated = false;
      state.strangerCode = false;
      state.investigation = null;
      void run();
    }
  }, 700);
}

void boot();
