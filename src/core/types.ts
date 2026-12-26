/**
 * Bouncer core types.
 *
 * The core is pure TypeScript with no DOM, Node or network dependencies, so the
 * same engine runs in the browser extension, the web playground, the MCP server
 * and the benchmark.
 */

export type ProviderId = "google" | "microsoft" | "github" | "discord" | "slack" | "generic";

/** "authorize" = classic consent screen. "device" = device-code entry page. */
export type FlowKind = "authorize" | "device" | "admin-consent";

/** 0 info · 1 low · 2 medium · 3 high · 4 critical */
export type Severity = 0 | 1 | 2 | 3 | 4;

export type CapabilityId =
  | "identity.basic"
  | "identity.email"
  | "identity.sensitive"
  | "offline"
  | "mail.read"
  | "mail.send"
  | "mail.modify"
  | "mail.settings"
  | "files.app"
  | "files.read"
  | "files.write"
  | "contacts.read"
  | "contacts.write"
  | "calendar.read"
  | "calendar.write"
  | "chat.read"
  | "chat.send"
  | "notes.read"
  | "notes.write"
  | "photos.read"
  | "health.read"
  | "media.manage"
  | "ads.manage"
  | "analytics.read"
  | "directory.read"
  | "directory.write"
  | "admin.security"
  | "code.read"
  | "code.write"
  | "code.admin"
  | "code.ci"
  | "cloud.manage"
  | "store.publish"
  | "script.run"
  | "community.join"
  | "community.admin"
  | "education.read"
  | "app.own"
  | "unknown";

export interface Capability {
  id: CapabilityId;
  /** Verb phrase that completes "This app could …" */
  label: string;
  /** Exposes data that is private to the account owner. */
  privateData?: boolean;
  /** Content that strangers can place in front of the app (inbound mail, shared docs, invites, issues, messages). */
  untrustedInput?: boolean;
  /** Can send data out of the account or act towards other people. */
  externalSink?: boolean;
  destructive?: boolean;
}

export interface ScopeInfo {
  scope: string;
  severity: Severity;
  caps: CapabilityId[];
  /** Plain-language name, e.g. "Read all your email". */
  title: string;
  /** What that really includes. */
  detail: string;
  /** What someone with bad intent does with it. Empty for harmless scopes. */
  abuse: string;
  /** False when Bouncer has no entry for this scope and is being conservative. */
  known: boolean;
}

export interface ParsedRequest {
  provider: ProviderId;
  providerName: string;
  flow: FlowKind;
  /** origin + pathname of the authorization endpoint. */
  endpoint: string;
  clientId?: string;
  scopes: string[];
  /** Slack scopes requested for a user token (they act as the person, not as a bot). */
  userScopes?: string[];
  redirectUri?: string;
  redirectHost?: string;
  /** Scheme of the redirect URI, e.g. "https", "http", or a native-app scheme. */
  redirectScheme?: string;
  responseType?: string;
  /** True when the request asks for a refresh token / long-lived access. */
  offline: boolean;
  /** Microsoft tenant segment, if any. */
  tenant?: string;
  /** Discord bot permission integer, if any. */
  botPermissions?: bigint;
  /** True for Bouncer's own clearly-labelled demo identity provider. */
  demo: boolean;
  /** Parameter names that were present (values of sensitive ones are never kept). */
  paramNames: string[];
  hasState: boolean;
  hasPkce: boolean;
}

export type Expectation = "expected" | "plausible" | "unexpected";

export interface ScopeAssessment extends ScopeInfo {
  expectation: Expectation;
}

export interface Finding {
  id: string;
  severity: Severity;
  /** One-line, plain language. */
  title: string;
  /** One or two sentences of why it matters. */
  detail: string;
  /** Points added to (or, if negative, removed from) the risk score. */
  points: number;
  kind: "permission" | "combo" | "identity" | "mismatch" | "flow" | "agent" | "trust";
}

export interface AttackPath {
  id: string;
  title: string;
  severity: Severity;
  /** Ordered steps an attacker would take. */
  steps: string[];
  /** What you lose. */
  impact: string;
}

export interface Trifecta {
  privateData: string[];
  untrustedInput: string[];
  externalSink: string[];
  complete: boolean;
}

export type Verdict = "allow" | "caution" | "danger" | "block";
export type Grade = "A" | "B" | "C" | "D" | "F";

export interface AppCategory {
  id: string;
  label: string;
  /** 0..1 — how sure the matcher is. */
  confidence: number;
  /** "lexical" (keywords), "embedding" (on-device model) or "none". */
  method: "lexical" | "embedding" | "none";
  /** For the keyword matcher: how many keyword matches support the category. */
  hits?: number;
}

export interface Destination {
  host?: string;
  registrable?: string;
  kind: "well-known" | "first-party" | "free-hosting" | "local" | "ip" | "insecure" | "unknown" | "none";
  note: string;
}

export interface AnalyzeInput {
  url: string;
  /** App name shown on the consent screen (attacker-controlled — used for display and mismatch only). */
  appName?: string;
  /** What the app says it does: page title / description of the site that started the flow. */
  purposeText?: string;
  /** Host of the page that started the flow, if known. */
  initiatorHost?: string;
  /** The user says they started this themselves from a tool they trust (device flows). */
  selfInitiated?: boolean;
  /** Evidence gathered by the investigator. */
  evidence?: {
    domainAgeDays?: number;
    unverifiedPublisher?: boolean;
  };
  /** Overrides the built-in keyword matcher (e.g. with the on-device embedding model). */
  category?: AppCategory;
}

export interface Report {
  request: ParsedRequest;
  appName?: string;
  category: AppCategory;
  destination: Destination;
  scopes: ScopeAssessment[];
  findings: Finding[];
  trifecta: Trifecta;
  blast: AttackPath[];
  score: number;
  grade: Grade;
  verdict: Verdict;
  headline: string;
  /** What to do right now. */
  advice: string[];
  /** Where to remove this app's access later. */
  revokeUrl: string;
  /** The three most important "this app could…" lines. */
  topPowers: string[];
}
