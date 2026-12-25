import type { ProviderId, ScopeInfo } from "./types";
import { GOOGLE, GOOGLE_PREFIX } from "./providers/google";
import { MICROSOFT } from "./providers/microsoft";
import { DISCORD, GITHUB, SLACK } from "./providers/others";
import { type Row, toInfo, unknownScope } from "./providers/shared";

function index(rows: Row[]): Map<string, Row> {
  const m = new Map<string, Row>();
  for (const r of rows) m.set(r[0].toLowerCase(), r);
  return m;
}

const TABLES: Record<Exclude<ProviderId, "generic">, Map<string, Row>> = {
  google: index(GOOGLE),
  microsoft: index(MICROSOFT),
  github: index(GITHUB),
  discord: index(DISCORD),
  slack: index(SLACK),
};

/** Microsoft resource prefixes that may precede a permission name. */
const MS_RESOURCE = /^(https?:\/\/[^/]+\/|api:\/\/[^/]+\/)/i;

function normalise(provider: ProviderId, scope: string): string {
  const s = scope.trim();
  if (provider === "google") {
    if (s.toLowerCase().startsWith(GOOGLE_PREFIX)) return s.slice(GOOGLE_PREFIX.length).toLowerCase();
    return s.toLowerCase();
  }
  if (provider === "microsoft") {
    return s.replace(MS_RESOURCE, "").toLowerCase();
  }
  return s.toLowerCase();
}

/**
 * Look up one scope. For generic providers, the standard OpenID Connect scopes
 * are still recognised; everything else is honestly reported as unknown.
 */
export function lookupScope(provider: ProviderId, scope: string): ScopeInfo {
  const key = normalise(provider, scope);

  if (provider !== "generic") {
    const row = TABLES[provider].get(key);
    if (row) return toInfo(row, scope);
    // Azure management and other resource ".default" requests.
    if (provider === "microsoft" && key.endsWith(".default")) {
      const row2 = TABLES.microsoft.get(".default")!;
      const info = toInfo(row2, scope);
      if (/management\.(azure|core)/i.test(scope)) {
        return {
          ...info,
          severity: 4,
          caps: ["cloud.manage"],
          title: "Everything you can do in Azure",
          abuse: "Reads cloud data and starts expensive servers on your bill.",
        };
      }
      return info;
    }
    return unknownScope(scope);
  }

  const oidc = TABLES.microsoft.get(key);
  if (oidc && ["openid", "profile", "email", "offline_access"].includes(key)) return toInfo(oidc, scope);
  return unknownScope(scope);
}

export function knownScopeCount(): number {
  return Object.values(TABLES).reduce((n, t) => n + t.size, 0);
}
