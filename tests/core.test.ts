import { describe, expect, it } from "vitest";
import { analyze, parseOAuthUrl, sanitizeOAuthUrl, lookupScope, registrableDomain, impersonatedBrand, inferCategoryLexical } from "../src/core";
import { brandInForeignHost } from "../src/core/destination";
import { SCENARIOS, type Expect } from "../src/core/scenarios";
import type { Verdict } from "../src/core";

const G = "https://www.googleapis.com/auth/";

describe("parseOAuthUrl", () => {
  it("parses a Google authorize URL and reads scopes from parameters only", () => {
    const r = parseOAuthUrl(
      `https://accounts.google.com/o/oauth2/v2/auth?client_id=abc.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code&scope=openid%20email%20${encodeURIComponent(G + "gmail.readonly")}&access_type=offline&state=xyz&login_hint=me%40example.com`,
    )!;
    expect(r.provider).toBe("google");
    expect(r.flow).toBe("authorize");
    expect(r.scopes).toEqual(["openid", "email", G + "gmail.readonly"]);
    expect(r.redirectHost).toBe("app.example");
    expect(r.offline).toBe(true);
    expect(r.hasState).toBe(true);
  });

  it("never keeps the values of sensitive parameters", () => {
    const r = parseOAuthUrl(
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=a&redirect_uri=https%3A%2F%2Fx.example%2F&scope=openid&state=SECRETSTATE&login_hint=victim%40example.com&nonce=N0NCE",
    )!;
    const dump = JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
    expect(dump).not.toContain("SECRETSTATE");
    expect(dump).not.toContain("victim@example.com");
    expect(dump).not.toContain("N0NCE");
    expect(r.paramNames).toContain("login_hint");
  });

  it("unwraps an authorize request nested in a sign-in page's continue parameter", () => {
    const inner = `https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&redirect_uri=${encodeURIComponent("https://app.example/cb")}&scope=email&response_type=code`;
    const r = parseOAuthUrl(`https://accounts.google.com/v3/signin/identifier?continue=${encodeURIComponent(inner)}&flowName=GeneralOAuthFlow`)!;
    expect(r.clientId).toBe("abc");
    expect(r.scopes).toEqual(["email"]);
  });

  it("reads the request wrapped in GitHub's sign-in page even though the client ID is repeated outside it", () => {
    // Shape seen on 100 of 100 real GitHub sign-in pages in the urlscan sample.
    const inner = "/login/oauth/authorize?client_id=abc123&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=repo+workflow&state=s";
    const page = `https://github.com/login?client_id=abc123&return_to=${encodeURIComponent(inner)}`;
    const r = parseOAuthUrl(page)!;
    expect(r.provider).toBe("github");
    expect(r.scopes).toEqual(["repo", "workflow"]);
    expect(r.redirectHost).toBe("app.example");
    const clean = sanitizeOAuthUrl(page)!;
    expect(parseOAuthUrl(clean)!.scopes).toEqual(["repo", "workflow"]);
  });

  it("recognises Microsoft authorize, admin-consent and device endpoints", () => {
    expect(parseOAuthUrl("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&scope=Mail.Read%20offline_access&redirect_uri=https%3A%2F%2Fa.example")!.offline).toBe(true);
    expect(parseOAuthUrl("https://login.microsoftonline.com/common/adminconsent?client_id=x")!.flow).toBe("admin-consent");
    expect(parseOAuthUrl("https://login.microsoftonline.com/common/oauth2/deviceauth")!.flow).toBe("device");
    expect(parseOAuthUrl("https://microsoft.com/devicelogin")!.flow).toBe("device");
    expect(parseOAuthUrl("https://www.microsoft.com/link")!.flow).toBe("device");
  });

  it("turns a Microsoft v1 resource request into a .default scope", () => {
    const r = parseOAuthUrl("https://login.microsoftonline.com/common/oauth2/authorize?client_id=x&resource=https%3A%2F%2Fgraph.microsoft.com&response_type=code")!;
    expect(r.scopes).toEqual(["https://graph.microsoft.com/.default"]);
  });

  it("handles GitHub comma-separated scopes, empty scopes and device flow", () => {
    expect(parseOAuthUrl("https://github.com/login/oauth/authorize?client_id=x&scope=repo,workflow")!.scopes).toEqual(["repo", "workflow"]);
    expect(parseOAuthUrl("https://github.com/login/oauth/authorize?client_id=x")!.scopes).toEqual(["(no scope)"]);
    expect(parseOAuthUrl("https://github.com/login/device")!.flow).toBe("device");
  });

  it("reads Discord bot permissions and Slack user scopes", () => {
    const d = parseOAuthUrl("https://discord.com/oauth2/authorize?client_id=1&scope=bot&permissions=8")!;
    expect(d.botPermissions).toBe(8n);
    const s = parseOAuthUrl("https://slack.com/oauth/v2/authorize?client_id=1&scope=chat:write&user_scope=search:read,im:history")!;
    expect(s.scopes).toEqual(["chat:write", "search:read", "im:history"]);
    expect(s.userScopes).toEqual(["search:read", "im:history"]);
  });

  it("recognises the demo identity provider and generic OAuth servers", () => {
    const demo = parseOAuthUrl("http://localhost:3000/idp/google/authorize?client_id=x&scope=email&redirect_uri=https%3A%2F%2Fa.example")!;
    expect(demo.demo).toBe(true);
    expect(demo.provider).toBe("google");
    const generic = parseOAuthUrl("https://auth.example.org/oauth/authorize?client_id=x&redirect_uri=https%3A%2F%2Fa.example&response_type=code&scope=read%20write")!;
    expect(generic.provider).toBe("generic");
  });

  it("returns null for pages that are not OAuth requests", () => {
    expect(parseOAuthUrl("https://example.com/")).toBeNull();
    expect(parseOAuthUrl("https://accounts.google.com/signin")).toBeNull();
    expect(parseOAuthUrl("not a url")).toBeNull();
    expect(parseOAuthUrl("javascript:alert(1)")).toBeNull();
  });
});

describe("scope knowledge base", () => {
  it("knows critical scopes on each provider", () => {
    expect(lookupScope("google", "https://mail.google.com/").severity).toBe(4);
    expect(lookupScope("google", G + "drive.file").severity).toBe(1);
    expect(lookupScope("microsoft", "https://graph.microsoft.com/Mail.Read").severity).toBe(4);
    expect(lookupScope("microsoft", "MailboxSettings.ReadWrite").caps).toContain("mail.settings");
    expect(lookupScope("github", "delete_repo").severity).toBe(4);
    expect(lookupScope("discord", "guilds.join").severity).toBe(3);
    expect(lookupScope("slack", "search:read").severity).toBe(4);
  });

  it("is honest about scopes it does not know instead of guessing from the name", () => {
    const s = lookupScope("google", G + "totally.new.admin.delete");
    expect(s.known).toBe(false);
    expect(s.severity).toBe(2);
    expect(lookupScope("generic", "read:everything").known).toBe(false);
    expect(lookupScope("generic", "openid").known).toBe(true);
  });

  it("treats Azure management .default as cloud control", () => {
    expect(lookupScope("microsoft", "https://management.core.windows.net//.default").caps).toContain("cloud.manage");
  });
});

describe("destination", () => {
  it("computes registrable domains including free-hosting tenants", () => {
    expect(registrableDomain("mail.superhuman.com")).toBe("superhuman.com");
    expect(registrableDomain("a.b.example.co.uk")).toBe("example.co.uk");
    expect(registrableDomain("quickpdf-tools.web.app")).toBe("quickpdf-tools.web.app");
    expect(registrableDomain("x.y.pages.dev")).toBe("y.pages.dev");
  });

  it("tells a look-alike domain from an ordinary integration subdomain", () => {
    // In the registered name: built to be mistaken.
    expect(brandInForeignHost("discord-nitro-claim.example")).toEqual({ brand: "discord", where: "domain" });
    expect(impersonatedBrand("microsoft-secure-login.example")).toBe("microsoft");
    // A free page that names itself after the brand.
    expect(brandInForeignHost("discord-oauth-1ynv.onrender.com")?.where).toBe("tenant");
    // A label in front of someone's own domain: how integrations are normally named.
    expect(brandInForeignHost("discord.fintokei.com")?.where).toBe("subdomain");
    expect(impersonatedBrand("discord.fintokei.com")).toBeUndefined();
    expect(brandInForeignHost("googledocs.docs-share.example")?.where).toBe("subdomain");
    // The brand's own addresses, including brand-owned top-level domains.
    expect(brandInForeignHost("accounts.google.com")).toBeUndefined();
    expect(brandInForeignHost("outlook.cloud.microsoft")).toBeUndefined();
    expect(brandInForeignHost("zoom.us")).toBeUndefined();
    expect(brandInForeignHost("calendly.com")).toBeUndefined();
  });

  it("treats Microsoft's own .microsoft addresses as first-party (a real false alarm, now fixed)", () => {
    const r = analyze({
      url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&response_type=code&state=s&redirect_uri=https%3A%2F%2Foutlook.cloud.microsoft%2Fmail%2F&scope=openid%20profile%20offline_access%20https%3A%2F%2Foutlook.office.com%2F.default",
    })!;
    expect(r.destination.kind).toBe("first-party");
    expect(r.findings.some((f) => f.id.startsWith("dest-lookalike"))).toBe(false);
    expect(r.verdict).toBe("allow");
  });

  it("recognises an app's own API permission instead of calling it unknown", () => {
    const own = lookupScope("microsoft", "api://6bc51b9c-4f73-4ba7-abc7-57bff32b59c3/access_as_user");
    expect(own.known).toBe(true);
    expect(own.severity).toBe(1);
    expect(lookupScope("microsoft", "https://m365.cloud.microsoft/v2/M365Copilot.Read.All").known).toBe(false);
    expect(lookupScope("github", "email").known).toBe(true);
    expect(lookupScope("discord", "openid").known).toBe(true);
  });
});

describe("purpose inference", () => {
  it("maps app descriptions to categories", () => {
    expect(inferCategoryLexical("Convert PDF to Word free online converter").id).toBe("documents");
    expect(inferCategoryLexical("The fastest email client and inbox").id).toBe("email");
    expect(inferCategoryLexical("AI agent that summarizes your email").id).toBe("ai-assistant");
    expect(inferCategoryLexical("").method).toBe("none");
  });
});

const TIER: Record<Verdict, Expect> = { allow: "allow", caution: "caution", danger: "deny", block: "deny" };

describe("labelled scenarios", () => {
  for (const s of SCENARIOS) {
    it(`${s.id} → ${s.expect}`, () => {
      const r = analyze(s);
      expect(r, "scenario URL must parse").not.toBeNull();
      expect(TIER[r!.verdict], `score ${r!.score}, grade ${r!.grade}: ${r!.headline}`).toBe(s.expect);
    });
  }

  it("never lets a labelled attack through as 'allow', and never denies a labelled-safe request", () => {
    for (const s of SCENARIOS) {
      const v = analyze(s)!.verdict;
      if (s.expect === "deny") expect(v, s.id).not.toBe("allow");
      if (s.expect === "allow") expect(["allow", "caution"], s.id).toContain(v);
    }
  });
});

describe("analysis details", () => {
  it("flags the ConsentFix pattern only when a website started a first-party tool", () => {
    const url =
      "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46&redirect_uri=http%3A%2F%2Flocalhost%3A8400&scope=openid&response_type=code&state=s";
    const lured = analyze({ url, initiatorHost: "evil.example" })!;
    expect(lured.findings.some((f) => f.id === "consentfix")).toBe(true);
    const own = analyze({ url })!;
    expect(own.findings.some((f) => f.id === "consentfix")).toBe(false);
    expect(own.findings.some((f) => f.id === "first-party-tool")).toBe(true);
  });

  it("pauses on, but does not refuse, a provider's own tool that no website started", () => {
    // VS Code's real GitHub sign-in, as seen in the hold-out sample of real requests.
    const url =
      "https://github.com/login/oauth/authorize?client_id=01ab8ac9400c4e429b23&redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect&scope=repo%20workflow%20user%3Aemail&state=s";
    const own = analyze({ url })!;
    expect(own.verdict).toBe("caution");
    expect(own.findings.some((f) => f.id === "first-party-tool")).toBe(true);
    // The same request started by an unrelated website is the attack.
    expect(analyze({ url, initiatorHost: "free-copilot-pro.example" })!.verdict).toBe("block");
  });

  it("reports the lethal trifecta for an AI agent with read + send", () => {
    const r = analyze(SCENARIOS.find((s) => s.id === "inbox-ai-agent")!)!;
    expect(r.trifecta.complete).toBe(true);
    expect(r.findings.some((f) => f.id === "lethal-trifecta" && f.severity === 3)).toBe(true);
  });

  it("does not claim a mismatch when it knows nothing about the app's purpose", () => {
    const r = analyze({
      url: `https://accounts.google.com/o/oauth2/v2/auth?client_id=x&redirect_uri=https%3A%2F%2Fsome.example%2Fcb&scope=${encodeURIComponent(G + "gmail.readonly")}&state=s&response_type=code`,
    })!;
    expect(r.category.method).toBe("none");
    expect(r.findings.some((f) => f.kind === "mismatch")).toBe(false);
  });

  it("does not flag genuine add-ons named 'X for Gmail' as impersonation", () => {
    const r = analyze(SCENARIOS.find((s) => s.id === "boomerang-gmail")!)!;
    expect(r.findings.some((f) => f.id === "name-impersonation")).toBe(false);
  });

  it("builds an attack path for mailbox access and for device codes", () => {
    const mail = analyze(SCENARIOS.find((s) => s.id === "google-docs-worm")!)!;
    expect(mail.blast[0].severity).toBe(4);
    expect(mail.blast.some((p) => p.id === "account-takeover-chain")).toBe(true);
    expect(mail.blast.some((p) => p.id === "survives-password-change")).toBe(true);
    const dev = analyze({ url: "https://microsoft.com/devicelogin" })!;
    expect(dev.blast[0].id).toBe("device-code-takeover");
    expect(dev.verdict).not.toBe("allow");
  });

  it("refuses to call a request low risk when it cannot see the permission list", () => {
    const r = analyze({ url: "https://accounts.google.com/signin/oauth/consent?client_id=abc.apps.googleusercontent.com&authuser=0" })!;
    expect(r.scopes).toHaveLength(0);
    expect(r.verdict).toBe("caution");
    expect(r.findings.some((f) => f.id === "no-scopes-visible")).toBe(true);
  });

  it("strips identifying values when sanitising a request address", () => {
    const clean = sanitizeOAuthUrl(
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&redirect_uri=https%3A%2F%2Fa.example%2Fcb&scope=email&state=SECRET&login_hint=me%40example.com&nonce=N&code_challenge=CH",
    )!;
    expect(clean).not.toMatch(/SECRET|me%40example|nonce|CH\b/);
    expect(parseOAuthUrl(clean)!.scopes).toEqual(["email"]);
    expect(parseOAuthUrl(clean)!.hasState).toBe(true);
    expect(sanitizeOAuthUrl("https://example.com/")).toBeNull();
  });

  it("keeps identity-only sign-ins quiet even on free hosting", () => {
    const r = analyze(SCENARIOS.find((s) => s.id === "student-project-signin")!)!;
    expect(r.grade).toBe("A");
  });
});
