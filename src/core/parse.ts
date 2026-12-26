import type { FlowKind, ParsedRequest, ProviderId } from "./types";
import { PROVIDER_NAMES } from "./providers/shared";

/**
 * Turns the address of a consent or device-code page into a structured request.
 *
 * Design rule: permissions are read ONLY from the OAuth request parameters,
 * never from text on the page. Page text is attacker-influenced (the app name
 * is whatever the app's author typed), while the parameters are what the
 * identity provider will actually act on.
 *
 * Privacy rule: values of `state`, `nonce`, `code_challenge`, `login_hint` and
 * similar parameters are never kept. Only their presence is recorded.
 */

const MS_HOSTS = new Set([
  "login.microsoftonline.com",
  "login.microsoft.com",
  "login.windows.net",
  "login.microsoftonline.us",
  "login.partner.microsoftonline.cn",
]);
const DISCORD_HOSTS = new Set(["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"]);
const DEMO_PATH = /^\/idp\/(google|microsoft|github|discord|slack)\/(authorize|device)\/?$/;

interface Match {
  provider: ProviderId;
  flow: FlowKind;
  tenant?: string;
  demo?: boolean;
}

function match(u: URL): Match | null {
  const host = u.hostname.toLowerCase();
  const path = u.pathname;
  const p = u.searchParams;

  const demo = DEMO_PATH.exec(path);
  if (demo && (demo[2] === "device" || p.has("client_id"))) {
    return {
      provider: demo[1] as ProviderId,
      flow: demo[2] === "device" ? "device" : "authorize",
      demo: true,
    };
  }

  if (host === "accounts.google.com") {
    if (/^\/o\/oauth2\/device\/usercode/.test(path)) return { provider: "google", flow: "device" };
    if ((/^\/o\/oauth2\/.*auth/.test(path) || /^\/signin\/oauth/.test(path)) && p.has("client_id")) {
      return { provider: "google", flow: "authorize" };
    }
  }
  if ((host === "www.google.com" || host === "google.com") && /^\/device\/?$/.test(path)) {
    return { provider: "google", flow: "device" };
  }

  if (MS_HOSTS.has(host)) {
    const dev = /^\/([^/]+)\/oauth2\/deviceauth/.exec(path);
    if (dev) return { provider: "microsoft", flow: "device", tenant: dev[1] };
    const admin = /^\/([^/]+)\/(?:v2\.0\/)?adminconsent/.exec(path);
    if (admin) return { provider: "microsoft", flow: "admin-consent", tenant: admin[1] };
    const auth = /^\/([^/]+)\/oauth2\/(?:v2\.0\/)?authorize/.exec(path);
    if (auth && p.has("client_id")) {
      const flow: FlowKind = p.get("prompt") === "admin_consent" ? "admin-consent" : "authorize";
      return { provider: "microsoft", flow, tenant: auth[1] };
    }
  }
  if (host === "login.live.com") {
    if (/^\/oauth20_remoteconnect\.srf/.test(path)) return { provider: "microsoft", flow: "device" };
    if (/^\/oauth20_authorize\.srf/.test(path) && p.has("client_id")) {
      return { provider: "microsoft", flow: "authorize", tenant: "consumers" };
    }
  }
  if ((host === "microsoft.com" || host === "www.microsoft.com") && /^\/(devicelogin|link)\/?$/.test(path)) {
    return { provider: "microsoft", flow: "device" };
  }
  if (host === "aka.ms" && /^\/devicelogin\/?$/i.test(path)) return { provider: "microsoft", flow: "device" };

  if (host === "github.com") {
    if (/^\/login\/device(\/|$)/.test(path)) return { provider: "github", flow: "device" };
    if (/^\/login\/oauth\/authorize/.test(path) && p.has("client_id")) {
      return { provider: "github", flow: "authorize" };
    }
  }

  if (DISCORD_HOSTS.has(host)) {
    if (/^\/activate\/?$/.test(path)) return { provider: "discord", flow: "device" };
    if (/^\/(api\/(v\d+\/)?)?oauth2\/authorize/.test(path) && p.has("client_id")) {
      return { provider: "discord", flow: "authorize" };
    }
  }

  if (host === "slack.com" || host.endsWith(".slack.com")) {
    if (/^\/(oauth\/(v2\/)?authorize|openid\/connect\/authorize)/.test(path) && p.has("client_id")) {
      return { provider: "slack", flow: "authorize" };
    }
  }

  // Any other identity provider that speaks standard OAuth 2.0.
  if (p.has("client_id") && (p.has("redirect_uri") || p.has("response_type"))) {
    return { provider: "generic", flow: "authorize" };
  }
  if (p.has("user_code") && /device|activate/i.test(path)) {
    return { provider: "generic", flow: "device" };
  }
  return null;
}

function splitScopes(raw: string | null): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  // "+" survives in addresses that were encoded twice; no real scope name contains one.
  for (const s of raw.split(/[\s,+]+/)) {
    const t = s.trim();
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    out.push(t);
  }
  return out;
}

function parseBig(raw: string | null): bigint | undefined {
  if (!raw || !/^\d{1,30}$/.test(raw)) return undefined;
  try {
    return BigInt(raw);
  } catch {
    return undefined;
  }
}

/** Parameters in which sign-in pages carry the request that led to them. */
const NESTED_KEYS = ["continue", "return_to", "redirect_url", "next"];

function tryUrl(s: string): URL | null {
  try {
    return new URL(s);
  } catch {
    return null;
  }
}

export function parseOAuthUrl(input: string, depth = 0): ParsedRequest | null {
  const u = tryUrl(input.trim());
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const p = u.searchParams;

  const direct = match(u);

  // Sign-in pages wrap the real request in a parameter such as `continue` (Google)
  // or `return_to` (GitHub), sometimes while repeating the client ID outside it.
  // Prefer the wrapped request when it says more than the page's own address does.
  if (depth === 0) {
    const directScopes = direct ? splitScopes(p.get("scope")).length : -1;
    for (const key of NESTED_KEYS) {
      const inner = p.get(key);
      if (!inner || !/client_id=/.test(inner)) continue;
      const abs = tryUrl(inner) ?? tryUrl(u.origin + (inner.startsWith("/") ? inner : "/" + inner));
      const parsed = abs ? parseOAuthUrl(abs.toString(), 1) : null;
      if (parsed && parsed.scopes.length > directScopes) return parsed;
    }
  }

  const m = direct;
  if (!m) return null;

  let scopes = splitScopes(p.get("scope"));
  const userScopes = m.provider === "slack" ? splitScopes(p.get("user_scope")) : [];
  if (userScopes.length) scopes = [...scopes, ...userScopes.filter((s) => !scopes.includes(s))];

  if (m.flow !== "device") {
    if (m.provider === "github" && scopes.length === 0) scopes = ["(no scope)"];
    if (m.provider === "microsoft" && scopes.length === 0) {
      const resource = p.get("resource");
      scopes = [resource ? `${resource.replace(/\/$/, "")}/.default` : ".default"];
    }
  }

  const redirectUri = p.get("redirect_uri") ?? undefined;
  let redirectHost: string | undefined;
  let redirectScheme: string | undefined;
  if (redirectUri) {
    const r = tryUrl(redirectUri);
    if (r) {
      redirectScheme = r.protocol.replace(/:$/, "");
      redirectHost = r.hostname ? r.hostname.toLowerCase() : undefined;
    } else {
      redirectScheme = /^([a-z][a-z0-9+.-]*):/i.exec(redirectUri)?.[1]?.toLowerCase();
    }
  }

  const lower = scopes.map((s) => s.toLowerCase());
  const responseType = p.get("response_type") ?? undefined;
  let offline = false;
  if (m.flow !== "device") {
    if (m.provider === "google") offline = p.get("access_type") === "offline";
    else if (m.provider === "microsoft") offline = lower.includes("offline_access");
    // GitHub OAuth-app tokens and Slack tokens do not expire by default; Discord
    // always issues a refresh token for the code grant.
    else if (m.provider === "github" || m.provider === "slack") offline = true;
    else if (m.provider === "discord") offline = (responseType ?? "code") === "code";
    else offline = lower.includes("offline_access") || p.get("access_type") === "offline";
  }

  return {
    provider: m.provider,
    providerName: PROVIDER_NAMES[m.provider],
    flow: m.flow,
    endpoint: u.origin + u.pathname,
    clientId: p.get("client_id") ?? undefined,
    scopes,
    userScopes: userScopes.length ? userScopes : undefined,
    redirectUri,
    redirectHost,
    redirectScheme,
    responseType,
    offline,
    tenant: m.tenant,
    botPermissions: m.provider === "discord" ? parseBig(p.get("permissions")) : undefined,
    demo: Boolean(m.demo),
    paramNames: [...new Set([...p.keys()])].sort(),
    hasState: p.has("state"),
    hasPkce: p.has("code_challenge"),
  };
}

/** Cheap pre-check used by the extension before running the full parser. */
export function looksLikeOAuth(url: string): boolean {
  return parseOAuthUrl(url) !== null;
}

/** The only request parameters Bouncer ever stores or passes on. */
const SAFE_PARAMS = new Set([
  "client_id", "scope", "user_scope", "redirect_uri", "response_type", "access_type", "permissions",
  "resource", "prompt", "user_code_present",
  // Demo identity provider hints.
  "app", "purpose", "from",
]);

/**
 * Rebuilds an OAuth request address with every identifying or secret value
 * removed (state, nonce, PKCE challenge, login hint, ID-token hint, user code).
 * Anything Bouncer keeps in memory or hands to another page goes through here.
 */
export function sanitizeOAuthUrl(input: string): string | null {
  const u = tryUrl(input.trim());
  if (!u || !parseOAuthUrl(input)) return null;
  // When the request is wrapped inside a sign-in page's address, sanitise the wrapped
  // request: it is the one parseOAuthUrl reads.
  const outer = match(u);
  const outerScopes = outer ? splitScopes(u.searchParams.get("scope")).length : -1;
  for (const key of NESTED_KEYS) {
    const inner = u.searchParams.get(key);
    if (!inner || !/client_id=/.test(inner)) continue;
    const abs = tryUrl(inner) ?? tryUrl(u.origin + (inner.startsWith("/") ? inner : "/" + inner));
    const parsed = abs ? parseOAuthUrl(abs.toString(), 1) : null;
    if (abs && parsed && parsed.scopes.length > outerScopes) return sanitizeOAuthUrl(abs.toString());
  }
  const out = new URL(u.origin + u.pathname);
  for (const [k, v] of u.searchParams) {
    if (!SAFE_PARAMS.has(k)) continue;
    if (k === "prompt" && v !== "admin_consent") continue;
    out.searchParams.append(k, v);
  }
  // Keep the flags the engine reads, without their values.
  if (u.searchParams.has("state")) out.searchParams.set("state", "x");
  if (u.searchParams.has("code_challenge")) out.searchParams.set("code_challenge", "x");
  return out.toString();
}
