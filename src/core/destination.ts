import type { Destination, ParsedRequest, ProviderId } from "./types";

/**
 * "Where do the keys go?"
 *
 * An app's name and logo on a consent screen are chosen by whoever registered
 * the app. The redirect address is different: the identity provider will only
 * deliver the access token to an address the app's developer pre-registered.
 * That makes the redirect host the most honest identifier on the page.
 */

/** Platforms where anyone can publish a page for free in minutes. */
const FREE_HOSTING = [
  "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
  "herokuapp.com", "github.io", "gitlab.io", "glitch.me", "repl.co", "replit.app", "replit.dev",
  "onrender.com", "railway.app", "fly.dev", "azurewebsites.net", "azurestaticapps.net",
  "blob.core.windows.net", "cloudfront.net", "amazonaws.com", "appspot.com", "run.app",
  "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net",
  "000webhostapp.com", "wixsite.com", "weebly.com", "blogspot.com", "sites.google.com",
  "notion.site", "webflow.io", "framer.app", "surge.sh", "deno.dev", "lovable.app", "bolt.new",
  "godaddysites.com", "square.site", "carrd.co", "typedream.app", "softr.app", "bubbleapps.io",
];

/** Two-part public suffixes Bouncer understands without shipping the full Public Suffix List. */
const TWO_PART_TLDS = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au", "co.nz", "co.in",
  "net.in", "org.in", "ac.in", "com.pk", "org.pk", "edu.pk", "com.br", "com.mx", "co.jp", "ne.jp",
  "co.kr", "com.cn", "com.sg", "com.my", "co.za", "com.tr", "com.ar", "com.co", "com.ng", "co.id",
  "com.bd", "com.eg", "com.sa", "co.il", "com.hk", "com.tw", "com.vn", "com.ph", "co.th",
]);

/** Widely used services. A redirect here means the tokens really go to that company. */
const WELL_KNOWN = new Set([
  "zoom.us", "calendly.com", "notion.so", "notion.com", "slack.com", "canva.com", "grammarly.com",
  "dropbox.com", "atlassian.com", "atlassian.net", "trello.com", "asana.com", "figma.com", "miro.com",
  "hubspot.com", "salesforce.com", "zapier.com", "ifttt.com", "make.com", "openai.com", "chatgpt.com",
  "anthropic.com", "claude.ai", "claude.com", "perplexity.ai", "vercel.com", "netlify.com", "gitlab.com",
  "linear.app", "loom.com", "docusign.com", "docusign.net", "adobe.com", "spotify.com", "medium.com",
  "duolingo.com", "khanacademy.org", "coursera.org", "edx.org", "quizlet.com", "kahoot.it", "kahoot.com",
  "airtable.com", "clickup.com", "monday.com", "todoist.com", "evernote.com", "box.com", "zendesk.com",
  "intercom.com", "mailchimp.com", "shopify.com", "stripe.com", "paypal.com", "squarespace.com",
  "wix.com", "wordpress.com", "typeform.com", "surveymonkey.com", "jotform.com", "superhuman.com",
  "spark.app", "readdle.com", "fastmail.com", "proton.me", "1password.com", "bitwarden.com",
  "lastpass.com", "dashlane.com", "okta.com", "auth0.com", "clerk.com", "clerk.dev", "supabase.co",
  "supabase.com", "firebase.google.com", "heroku.com", "render.com", "railway.app", "replit.com",
  "codesandbox.io", "stackblitz.com", "jetbrains.com", "sentry.io", "datadoghq.com", "circleci.com",
  "travis-ci.com", "codecov.io", "snyk.io", "sonarcloud.io", "npmjs.com", "docker.com",
  "digitalocean.com", "cloudflare.com", "twitch.tv", "reddit.com", "x.com", "twitter.com",
  "linkedin.com", "facebook.com", "instagram.com", "pinterest.com", "tiktok.com", "snapchat.com",
  "telegram.org", "whatsapp.com", "signal.org", "discord.com", "discord.gg", "mee6.xyz", "dyno.gg",
  "carl.gg", "top.gg", "cursor.com", "cursor.sh", "codeium.com", "windsurf.com", "tabnine.com",
  "otter.ai", "fireflies.ai", "fathom.video", "read.ai", "tldv.io", "reclaim.ai", "motion.com",
  "cal.com", "doodle.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "yahoo.com",
  "ebay.com", "booking.com", "airbnb.com", "uber.com", "netflix.com", "turnitin.com", "instructure.com",
  "blackboard.com", "moodle.com", "edmodo.com", "classdojo.com", "nearpod.com", "padlet.com",
  "xero.com", "intuit.com", "quickbooks.com", "wave.com", "freshbooks.com", "expensify.com",
  "gusto.com", "rippling.com", "bamboohr.com", "workday.com", "greenhouse.io", "lever.co",
]);

/** Domains each provider uses for its own first-party redirects. */
const FIRST_PARTY: Record<ProviderId, string[]> = {
  google: ["google.com", "googleusercontent.com", "withgoogle.com", "youtube.com", "gstatic.com"],
  microsoft: [
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com",
    "sharepoint.com", "azure.com", "windows.net", "msauth.net", "vscode.dev", "visualstudio.com",
    "bing.com", "skype.com", "xbox.com", "linkedin.com", "github.com",
  ],
  github: ["github.com", "githubusercontent.com", "github.dev", "githubapp.com", "vscode.dev"],
  discord: ["discord.com", "discordapp.com", "discord.gg"],
  slack: ["slack.com", "slack-edge.com"],
  generic: [],
};

/** Brands attackers put inside look-alike hostnames, with the domains that really belong to them. */
const BRAND_DOMAINS: Record<string, string[]> = {
  google: FIRST_PARTY.google,
  gmail: FIRST_PARTY.google,
  microsoft: FIRST_PARTY.microsoft,
  office365: FIRST_PARTY.microsoft,
  outlook: FIRST_PARTY.microsoft,
  onedrive: FIRST_PARTY.microsoft,
  sharepoint: FIRST_PARTY.microsoft,
  github: FIRST_PARTY.github,
  discord: FIRST_PARTY.discord,
  slack: FIRST_PARTY.slack,
  apple: ["apple.com"],
  icloud: ["icloud.com", "apple.com"],
  paypal: ["paypal.com"],
  docusign: ["docusign.com", "docusign.net"],
  dropbox: ["dropbox.com", "dropboxusercontent.com"],
  zoom: ["zoom.us", "zoom.com"],
  adobe: ["adobe.com"],
  amazon: ["amazon.com", "amazonaws.com", "aws.amazon.com"],
  steam: ["steampowered.com", "steamcommunity.com"],
  nitro: FIRST_PARTY.discord,
};

/**
 * Top-level domains that belong to a provider outright. "outlook.cloud.microsoft"
 * is Microsoft's own address, however unusual it looks.
 * (Found by running Bouncer on real requests: it had called these imitations.)
 */
const BRAND_TLDS: Record<string, ProviderId> = {
  microsoft: "microsoft", azure: "microsoft", office: "microsoft", xbox: "microsoft", windows: "microsoft",
  bing: "microsoft", skype: "microsoft",
  google: "google", youtube: "google", gmail: "google", android: "google", chrome: "google",
};

/** The provider that owns this host's top-level domain, if it is a brand-owned one. */
export function brandTldOwner(host: string): ProviderId | undefined {
  return BRAND_TLDS[host.toLowerCase().replace(/\.$/, "").split(".").pop() ?? ""];
}

function isIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

function isLocal(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || /^127\./.test(host) || host === "[::1]" || host === "::1";
}

function endsWithDomain(host: string, domain: string): boolean {
  return host === domain || host.endsWith("." + domain);
}

export function freeHostingSuffix(host: string): string | undefined {
  return FREE_HOSTING.find((s) => endsWithDomain(host, s));
}

/** Best-effort registrable domain ("evil.example.co.uk" → "example.co.uk"). */
export function registrableDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (isIp(h) || isLocal(h)) return h;
  const free = freeHostingSuffix(h);
  if (free) {
    if (h === free) return h;
    const rest = h.slice(0, -(free.length + 1)).split(".");
    return `${rest[rest.length - 1]}.${free}`;
  }
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const lastTwo = parts.slice(-2).join(".");
  if (TWO_PART_TLDS.has(lastTwo)) return parts.slice(-3).join(".");
  return lastTwo;
}

export interface BrandUse {
  brand: string;
  /**
   * "domain"    – in the name someone registered (discord-nitro-claim.com): built to be mistaken.
   * "tenant"    – in a free-hosting page name (discord-login.onrender.com): cheap to create, used by
   *               hobby projects and phishing alike.
   * "subdomain" – a label in front of an unrelated company's own domain (discord.acme.com): the
   *               ordinary way to name an integration.
   */
  where: "domain" | "tenant" | "subdomain";
}

/** A brand name that appears in a host that does not belong to that brand, and where it appears. */
export function brandInForeignHost(host: string): BrandUse | undefined {
  const h = host.toLowerCase();
  if (brandTldOwner(h)) return undefined;
  const reg = registrableDomain(h);
  const free = freeHostingSuffix(h);
  for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
    if (!h.includes(brand)) continue;
    if (domains.some((d) => endsWithDomain(h, d))) continue;
    const own = free ? reg.slice(0, -(free.length + 1)) : reg;
    if (own.includes(brand)) return { brand, where: free ? "tenant" : "domain" };
    if (h.slice(0, -reg.length).includes(brand)) return { brand, where: "subdomain" };
  }
  return undefined;
}

/** A brand name in the registered part of a host that is not that brand's. */
export function impersonatedBrand(host: string): string | undefined {
  const use = brandInForeignHost(host);
  return use && use.where !== "subdomain" ? use.brand : undefined;
}

export function classifyDestination(req: ParsedRequest): Destination {
  if (!req.redirectUri) {
    return {
      kind: "none",
      note:
        req.flow === "device"
          ? "A device-code sign-in has no return address. Access goes to whichever device asked for the code."
          : "No return address is visible in this request.",
    };
  }

  const host = req.redirectHost;
  const scheme = req.redirectScheme ?? "";

  if (!host || !/^https?$/.test(scheme)) {
    return {
      host,
      kind: "local",
      note: `Access is handed to a program installed on a device (${scheme || "native"} link), not to a website.`,
    };
  }
  if (isLocal(host)) {
    return {
      host,
      registrable: host,
      kind: "local",
      note: "Access is handed to a program running on the computer that started this sign-in.",
    };
  }
  if (isIp(host)) {
    return {
      host,
      registrable: host,
      kind: "ip",
      note: "Access is sent to a bare IP address. Legitimate apps almost always use a named website.",
    };
  }

  const reg = registrableDomain(host);
  if (scheme === "http") {
    return { host, registrable: reg, kind: "insecure", note: `Access is sent to ${host} without encryption.` };
  }
  if (FIRST_PARTY[req.provider].some((d) => endsWithDomain(host, d)) || brandTldOwner(host) === req.provider) {
    return {
      host,
      registrable: reg,
      kind: "first-party",
      note: `Access stays with ${req.providerName}'s own app at ${host}.`,
    };
  }
  const free = freeHostingSuffix(host);
  if (free) {
    return {
      host,
      registrable: reg,
      kind: "free-hosting",
      note: `Access is sent to ${host}, a free page anyone can create on ${free} in minutes.`,
    };
  }
  if (WELL_KNOWN.has(reg) || WELL_KNOWN.has(host)) {
    return { host, registrable: reg, kind: "well-known", note: `Access is sent to ${reg}, a widely used service.` };
  }
  return {
    host,
    registrable: reg,
    kind: "unknown",
    note: `Access is sent to ${host}. Bouncer has no record of this website.`,
  };
}
