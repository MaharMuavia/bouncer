import type { CapabilityId, ProviderId, ScopeInfo, Severity } from "../types";

/** Compact knowledge-base row: [scope, severity, capabilities, title, detail, abuse] */
export type Row = [string, Severity, CapabilityId[], string, string, string];

export function toInfo(row: Row, scope: string): ScopeInfo {
  const [, severity, caps, title, detail, abuse] = row;
  return { scope, severity, caps, title, detail, abuse, known: true };
}

/**
 * Scopes Bouncer has never seen get a deliberately conservative medium rating.
 * It does not guess meaning from words like "admin" or "read" inside the name:
 * a wrong guess in a security tool is worse than an honest "unknown".
 */
export function unknownScope(scope: string): ScopeInfo {
  return {
    scope,
    severity: 2,
    caps: ["unknown"],
    title: `Unrecognised permission "${truncate(scope, 60)}"`,
    detail:
      "Bouncer has no entry for this permission, so it is treated as medium risk. Read the provider's own description carefully.",
    abuse: "",
    known: false,
  };
}

export function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export const PROVIDER_NAMES: Record<ProviderId, string> = {
  google: "Google",
  microsoft: "Microsoft",
  github: "GitHub",
  discord: "Discord",
  slack: "Slack",
  generic: "this service",
};

/** Where a user removes an app's access after the fact. */
export const REVOKE_URLS: Record<ProviderId, string> = {
  google: "https://myaccount.google.com/connections",
  microsoft: "https://myapps.microsoft.com/",
  github: "https://github.com/settings/applications",
  discord: "https://discord.com/channels/@me (User Settings → Authorized Apps)",
  slack: "https://slack.com/apps/manage",
  generic: "the service's security or connected-apps settings",
};
