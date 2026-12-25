import { parseOAuthUrl } from "./parse";
import type { Scenario } from "./scenarios";

/**
 * Maps a scenario onto Bouncer's own demo identity provider, so the extension
 * can be shown working without signing in to a real account.
 *
 * The demo provider lives at /idp/{provider}/{authorize|device} and carries the
 * same OAuth parameters as the real request, plus three demo-only hints
 * (`app`, `purpose`, `from`) that stand in for what the extension would
 * otherwise read from the real page and from the tab's history.
 */
export function demoPath(s: Scenario): string | null {
  const req = parseOAuthUrl(s.url);
  if (!req || req.provider === "generic") return null;
  const src = new URL(s.url);
  const q = new URLSearchParams(src.search);
  if (s.appName) q.set("app", s.appName);
  if (s.purposeText) q.set("purpose", s.purposeText);
  if (s.initiatorHost) q.set("from", s.initiatorHost);
  if (req.flow === "admin-consent") q.set("prompt", "admin_consent");
  const flow = req.flow === "device" ? "device" : "authorize";
  const qs = q.toString();
  return `/idp/${req.provider}/${flow}${qs ? `?${qs}` : ""}`;
}

/** Demo-only hints the extension may read when (and only when) the page is the demo provider. */
export function demoHints(url: string): { appName?: string; purposeText?: string; initiatorHost?: string } {
  try {
    const p = new URL(url).searchParams;
    return {
      appName: p.get("app") ?? undefined,
      purposeText: p.get("purpose") ?? undefined,
      initiatorHost: p.get("from") ?? undefined,
    };
  } catch {
    return {};
  }
}
