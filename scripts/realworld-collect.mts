/**
 * Reality check, step 1: collect real permission requests seen in the wild.
 *
 * Source: urlscan.io's public search index of scanned pages. It holds many
 * thousands of pages that ended up on a Google, Microsoft, GitHub or Discord
 * consent or sign-in screen, together with the site that sent the browser there.
 * Nobody chose these requests to suit Bouncer, which is the point: the
 * hand-written benchmark shows the engine does what it was designed to do, this
 * shows what it does on requests it has never seen.
 *
 * Privacy: scanned addresses can contain a login hint (someone's email address)
 * or a state value. Every address is passed through Bouncer's sanitiser before
 * it is kept, and the raw address is never written or printed.
 *
 *   npx tsx scripts/realworld-collect.mts     → bench/realworld-requests.json
 *   npx tsx scripts/realworld-report.mts      → what Bouncer says about them
 *
 * A second, untouched sample for checking that fixes generalise:
 *   SKIP_PAGES=3 DEEP=0 OUT=bench/realworld-holdout.json npx tsx scripts/realworld-collect.mts
 *   IN=bench/realworld-holdout.json npx tsx scripts/realworld-report.mts
 * It skips the pages the first sample came from and drops any request already in it.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseOAuthUrl, sanitizeOAuthUrl } from "../src/core";

const QUERIES: [string, string][] = [
  ["google", "page.domain:accounts.google.com AND page.url:client_id"],
  ["microsoft", "page.domain:login.microsoftonline.com AND page.url:client_id"],
  ["microsoft", "page.domain:login.live.com AND page.url:client_id"],
  ["github", "page.domain:github.com AND page.url:client_id"],
  ["discord", "page.domain:discord.com AND page.url:client_id"],
];
const PAGES = Number(process.env.PAGES ?? 4); // 100 results per page
const SKIP_PAGES = Number(process.env.SKIP_PAGES ?? 0);
const OUT = process.env.OUT ?? "bench/realworld-requests.json";
const FIRST = "bench/realworld-requests.json";
const IDP = /(^|\.)(google\.com|microsoftonline\.com|microsoft\.com|live\.com|github\.com|discord\.com|discordapp\.com)$/;

interface Hit {
  _id?: string;
  page?: { url?: string };
  task?: { url?: string; domain?: string; time?: string };
  sort?: unknown[];
}

/** How many scans to open in full to recover a permission list Google no longer shows in the address. */
const DEEP_LIMIT = Number(process.env.DEEP ?? 150);
let deep = 0;

/**
 * Google replaces the request with an opaque token after the first redirect, so
 * the address of the scanned page names the app but not its permissions. The
 * scan's request log still holds the first request, which does.
 */
async function firstRequestWithScopes(id: string, provider: string): Promise<string | undefined> {
  const res = await fetch(`https://urlscan.io/api/v1/result/${id}/`, {
    headers: { "user-agent": "bouncer-reality-check/1.0" },
    signal: AbortSignal.timeout(60_000),
  }).catch(() => null);
  if (!res?.ok) return undefined;
  const data = (await res.json().catch(() => null)) as { data?: { requests?: { request?: { request?: { url?: string } } }[] } } | null;
  for (const r of data?.data?.requests ?? []) {
    const u = r.request?.request?.url;
    if (!u || u.length > 6000) continue;
    const p = parseOAuthUrl(u);
    if (p && p.provider === provider && p.scopes.length > 0) return u;
  }
  return undefined;
}
export interface RealRequest {
  provider: string;
  url: string;
  /** Site that sent the browser to the provider, when the scan recorded one. */
  startHost?: string;
  scannedOn: string;
}

async function search(q: string, after?: unknown[]): Promise<Hit[]> {
  const params = new URLSearchParams({ q, size: "100" });
  if (after) params.set("search_after", after.join(","));
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch(`https://urlscan.io/api/v1/search/?${params}`, {
      headers: { "user-agent": "bouncer-reality-check/1.0" },
      signal: AbortSignal.timeout(60_000),
    }).catch(() => null);
    if (res?.ok) return ((await res.json()) as { results?: Hit[] }).results ?? [];
    await new Promise((r) => setTimeout(r, 4000 * (attempt + 1)));
  }
  return [];
}

/**
 * Keeps only the site address of the return link. Its path and query can carry
 * tenant names, user IDs or tokens, and Bouncer needs none of them.
 */
function minimise(url: string): string {
  const u = new URL(url);
  const redirect = u.searchParams.get("redirect_uri");
  if (redirect) {
    try {
      const r = new URL(redirect);
      u.searchParams.set("redirect_uri", /^https?:$/.test(r.protocol) ? `${r.origin}/` : `${r.protocol}//app`);
    } catch {
      u.searchParams.set("redirect_uri", "invalid:");
    }
  }
  u.searchParams.delete("resource");
  return u.toString();
}

const keyOf = (url: string) => {
  const req = parseOAuthUrl(url)!;
  return [req.provider, req.clientId, [...req.scopes].sort().join(" "), req.redirectHost ?? ""].join("|").toLowerCase();
};
const seen = new Set<string>();
// A hold-out sample must not repeat requests from the first one.
if (OUT !== FIRST && existsSync(FIRST)) {
  for (const r of (JSON.parse(readFileSync(FIRST, "utf8")) as { requests: RealRequest[] }).requests) seen.add(keyOf(r.url));
}
const out: RealRequest[] = [];
let scanned = 0;

for (const [provider, q] of QUERIES) {
  let after: unknown[] | undefined;
  for (let page = 0; page < SKIP_PAGES + PAGES; page++) {
    const hits = await search(q, after);
    if (!hits.length) break;
    after = hits[hits.length - 1].sort;
    if (page < SKIP_PAGES) {
      await new Promise((r) => setTimeout(r, 1500));
      continue;
    }
    for (const h of hits) {
      scanned++;
      // The page the scan landed on, or failing that the address that was submitted.
      let raw = [h.page?.url, h.task?.url].find((u) => u && parseOAuthUrl(u)?.provider === provider);
      if (provider === "google" && h._id && deep < DEEP_LIMIT && !(raw && parseOAuthUrl(raw)!.scopes.length)) {
        deep++;
        raw = (await firstRequestWithScopes(h._id, provider)) ?? raw;
        await new Promise((r) => setTimeout(r, 700));
      }
      if (!raw) continue;
      const clean = sanitizeOAuthUrl(raw);
      const url = clean ? minimise(clean) : null;
      const req = url ? parseOAuthUrl(url) : null;
      if (!url || !req || req.flow === "device" || !req.clientId) continue;
      // One entry per distinct request: same app, same permissions, same destination.
      const key = keyOf(url);
      if (seen.has(key)) continue;
      seen.add(key);
      const startHost = h.task?.domain && !IDP.test(h.task.domain) ? h.task.domain.toLowerCase() : undefined;
      out.push({ provider, url, startHost, scannedOn: (h.task?.time ?? "").slice(0, 10) });
    }
    process.stdout.write(`\r${provider.padEnd(10)} page ${page + 1}/${SKIP_PAGES + PAGES}  ·  ${scanned} scans read, ${out.length} distinct requests kept   `);
    await new Promise((r) => setTimeout(r, 1500));
    if (!after) break;
  }
}

writeFileSync(
  OUT,
  JSON.stringify({ source: "urlscan.io public search", collectedOn: new Date().toISOString().slice(0, 10), scansRead: scanned, requests: out }, null, 1) + "\n",
);
const per = out.reduce<Record<string, number>>((m, r) => ((m[r.provider] = (m[r.provider] ?? 0) + 1), m), {});
console.log(`\nKept ${out.length} distinct requests from ${scanned} scans: ${Object.entries(per).map(([k, v]) => `${k} ${v}`).join(" · ")}`);
