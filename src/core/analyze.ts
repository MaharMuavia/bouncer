import type {
  AnalyzeInput,
  CapabilityId,
  Finding,
  Grade,
  ParsedRequest,
  ProviderId,
  Report,
  ScopeAssessment,
  Severity,
  Trifecta,
  Verdict,
} from "./types";
import { blastRadius } from "./blast";
import { CAPABILITIES } from "./capabilities";
import { knownClient } from "./clients";
import { brandInForeignHost, classifyDestination } from "./destination";
import { parseOAuthUrl } from "./parse";
import { DISCORD_PERMISSION_BITS } from "./providers/others";
import { REVOKE_URLS } from "./providers/shared";
import { inferCategoryLexical, scopeExpectation } from "./purpose";
import { lookupScope } from "./scopes";

/** Risk points per scope severity, and how much each additional scope still adds. */
const SEVERITY_POINTS = [0, 3, 10, 22, 38] as const;
const DECAY = [1, 0.6, 0.4, 0.3, 0.2, 0.15, 0.1];

const TRUST_WORDS =
  /\b(security|secure|verification|verify|verified|support|helpdesk|help desk|service desk|admin|administrator|update|upgrade|protection|authenticator|compliance|alert|recovery|billing|it department)\b/i;

const BRAND_WORDS: Record<ProviderId, string[]> = {
  google: ["google", "gmail", "g suite", "google workspace"],
  microsoft: ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint", "m365", "azure"],
  github: ["github"],
  discord: ["discord", "nitro"],
  slack: ["slack"],
  generic: [],
};

const PROVIDER_HOSTS: Record<ProviderId, RegExp> = {
  google: /(^|\.)google\.com$|(^|\.)youtube\.com$/i,
  microsoft: /(^|\.)(microsoft|microsoftonline|live|office|office365|outlook|azure)\.com$/i,
  github: /(^|\.)github\.com$/i,
  discord: /(^|\.)discord(app)?\.com$/i,
  slack: /(^|\.)slack\.com$/i,
  generic: /$^/,
};

function isLocalHost(h: string): boolean {
  return h === "localhost" || /^127\./.test(h) || h === "[::1]";
}

/**
 * True when the app's display name presents itself as the provider or as an
 * official function ("Google Docs", "Microsoft Security Update"). Names of the
 * form "Something for Gmail" are normal for genuine add-ons and are not flagged.
 */
function nameClaimsOfficial(name: string, provider: ProviderId): string | undefined {
  const n = name.toLowerCase().trim();
  for (const brand of BRAND_WORDS[provider]) {
    const idx = n.indexOf(brand);
    if (idx === -1) continue;
    const before = n.slice(0, idx).trimEnd();
    if (/\b(for|to|with|on|in|from|via)$/.test(before)) continue;
    if (idx === 0 || TRUST_WORDS.test(n)) return brand;
  }
  return undefined;
}

function grade(score: number): Grade {
  if (score < 15) return "A";
  if (score < 35) return "B";
  if (score < 55) return "C";
  if (score < 75) return "D";
  return "F";
}

const VERDICTS: Record<Grade, Verdict> = { A: "allow", B: "allow", C: "caution", D: "danger", F: "block" };

/** Ends a phrase with a full stop unless it already ends with punctuation. */
function sentence(s: string): string {
  return /[.?!]$/.test(s) ? s : s + ".";
}

function lowerFirst(s: string): string {
  return s ? s[0].toLowerCase() + s.slice(1) : s;
}

function assessScopes(req: ParsedRequest, category: Report["category"]): ScopeAssessment[] {
  const userScopes = new Set((req.userScopes ?? []).map((s) => s.toLowerCase()));
  return req.scopes.map((raw) => {
    let info = lookupScope(req.provider, raw);

    // Slack user-token scopes act as the person rather than as a bot.
    if (userScopes.has(raw.toLowerCase()) && info.severity >= 2 && info.severity < 4) {
      info = {
        ...info,
        severity: (info.severity + 1) as Severity,
        title: `${info.title} (as you)`,
      };
    }

    // A Discord bot is only as dangerous as the permission number that comes with it.
    if (req.provider === "discord" && raw.toLowerCase() === "bot" && req.botPermissions !== undefined) {
      const perms = DISCORD_PERMISSION_BITS.filter((p) => (req.botPermissions! & p.bit) !== 0n);
      if (perms.some((p) => p.critical)) {
        info = {
          ...info,
          severity: 4,
          title: "Add a bot with Administrator power",
          detail: "The bot would get every permission in the server and bypass all channel restrictions.",
          abuse: "An administrator bot can ban every member and delete every channel in seconds.",
        };
      } else if (perms.length) {
        info = {
          ...info,
          severity: 3,
          title: "Add a bot with moderation powers",
          detail: `Requested: ${perms.map((p) => p.label.toLowerCase()).join(", ")}.`,
          abuse: "A bot with these permissions can remove members or wipe messages.",
        };
      } else {
        info = { ...info, severity: 1, caps: ["community.join"], title: "Add a bot with basic permissions", abuse: "" };
      }
    }

    return { ...info, expectation: scopeExpectation(category, info.caps) };
  });
}

function trifecta(caps: Set<CapabilityId>): Trifecta {
  const pick = (flag: "privateData" | "untrustedInput" | "externalSink") =>
    [...caps].filter((c) => CAPABILITIES[c][flag]).map((c) => CAPABILITIES[c].label);
  const t = {
    privateData: pick("privateData"),
    untrustedInput: pick("untrustedInput"),
    externalSink: pick("externalSink"),
  };
  return {
    ...t,
    complete: t.privateData.length > 0 && t.untrustedInput.length > 0 && t.externalSink.length > 0,
  };
}

export function analyze(input: AnalyzeInput): Report | null {
  const req = parseOAuthUrl(input.url);
  if (!req) return null;
  return analyzeRequest(req, input);
}

export function analyzeRequest(req: ParsedRequest, input: Omit<AnalyzeInput, "url"> = {}): Report {
  const appName = input.appName?.trim() || undefined;
  const category =
    input.category ?? inferCategoryLexical([appName, input.purposeText].filter(Boolean).join(". "));

  const scopes = assessScopes(req, category);
  const caps = new Set<CapabilityId>(scopes.flatMap((s) => s.caps));
  if (req.offline) caps.add("offline");
  const has = (c: CapabilityId) => caps.has(c);
  const maxSeverity = scopes.reduce<Severity>((m, s) => (s.severity > m ? s.severity : m), 0);

  const destination = classifyDestination(req);
  const client = knownClient(req.provider, req.clientId);
  const initiator = input.initiatorHost?.toLowerCase();
  const webInitiated = Boolean(
    initiator && !PROVIDER_HOSTS[req.provider].test(initiator) && !isLocalHost(initiator),
  );
  const isDevice = req.flow === "device";

  const findings: Finding[] = [];
  const add = (f: Finding) => findings.push(f);

  // ── 1. Raw permission weight ───────────────────────────────────────────────
  const sorted = [...scopes].sort((a, b) => b.severity - a.severity);
  let permissionPoints = 0;
  sorted.forEach((s, i) => {
    permissionPoints += SEVERITY_POINTS[s.severity] * (DECAY[i] ?? 0.1);
  });
  permissionPoints = Math.min(68, permissionPoints);

  const unknown = scopes.filter((s) => !s.known);
  if (unknown.length) {
    add({
      id: "unknown-scopes",
      kind: "permission",
      severity: 2,
      title: `${unknown.length} permission${unknown.length > 1 ? "s" : ""} Bouncer does not recognise`,
      detail:
        "They are counted as medium risk rather than guessed from their names. Read the provider's own wording for them.",
      points: Math.min(8, unknown.length * 4),
    });
  }

  // An authorize request with no visible permission list is not "low risk": it
  // means Bouncer is blind, and it must say so rather than wave the request through.
  const blind = !isDevice && req.flow === "authorize" && req.scopes.length === 0;
  if (blind) {
    add({
      id: "no-scopes-visible",
      kind: "permission",
      severity: 2,
      title: "Bouncer could not see which permissions are requested",
      detail:
        "This address names the app but not what it is asking for. Read the provider's own list on the screen before deciding.",
      points: 36,
    });
  }

  // ── 2. Dangerous combinations ──────────────────────────────────────────────
  const combos: Finding[] = [];
  const combo = (id: string, severity: Severity, points: number, title: string, detail: string) =>
    combos.push({ id, kind: "combo", severity, points, title, detail });

  if (has("mail.read") && has("mail.send")) {
    combo("combo-mail-read-send", 4, 12, "Can read your mail and reply as you",
      "That is everything needed to reset passwords on your other accounts and to answer people in your name.");
  }
  if (has("mail.send") && (has("contacts.read") || has("directory.read"))) {
    combo("combo-worm", 4, 10, "Can email everyone you know, as you",
      "This exact pairing powered the 2017 “Google Docs” worm, which spread to about a million accounts in an hour.");
  }
  if (has("mail.settings")) {
    combo("combo-mail-rules", 4, 10, "Can create hidden mail rules",
      "Forwarding and auto-delete rules are how business-email fraud stays invisible, and they outlive the app.");
  }
  if (has("mail.read") && req.offline && !has("mail.send")) {
    combo("combo-mail-offline", 3, 8, "Can read your inbox silently, long-term",
      "The app keeps reading new mail in the background without you opening it.");
  }
  if (has("files.read") && has("files.write")) {
    combo("combo-files-rw", 3, 6, "Can copy and then destroy your files",
      "Read plus write on everything is what ransomware needs.");
  }
  if (has("code.ci") && (has("code.write") || has("code.read"))) {
    combo("combo-supply-chain", 4, 12, "Can change how your software is built",
      "Build automation runs with your stored secrets. One edited workflow can leak every deploy key.");
  }
  if (has("code.admin")) {
    combo("combo-code-admin", 4, 8, "Can add its own keys or delete repositories",
      "An added SSH key keeps working after the app is removed.");
  }
  if (has("admin.security")) {
    combo("combo-admin-security", 4, 15, "Can change sign-in security itself",
      "Roles, policies or MFA methods: the controls that are supposed to stop an attacker.");
  }
  if (has("directory.write")) {
    combo("combo-directory-write", 4, 8, "Can create or change accounts in your organisation",
      "A new hidden account is the simplest way to stay in.");
  }
  if (has("store.publish")) {
    combo("combo-store", 4, 12, "Can ship software updates to your users",
      "A poisoned update reaches everyone who installed what you publish.");
  }
  if (has("cloud.manage")) {
    combo("combo-cloud", 4, 8, "Can control cloud resources billed to you",
      "Data theft and crypto-mining on your bill are both one API call away.");
  }
  combos.sort((a, b) => b.points - a.points);
  let comboPoints = 0;
  for (const c of combos) {
    const room = 30 - comboPoints;
    if (room <= 0) c.points = 0;
    else c.points = Math.min(c.points, room);
    comboPoints += c.points;
    add(c);
  }

  if (req.offline && maxSeverity >= 3) {
    add({
      id: "persistence",
      kind: "permission",
      severity: 3,
      title: "Access survives a password change",
      detail:
        "The app keeps a long-lived token. Changing your password does not cut it off; only removing the app does.",
      points: 6,
    });
  }

  // ── 3. Flow-level risks ────────────────────────────────────────────────────
  if (isDevice) {
    add({
      id: "device-code",
      kind: "flow",
      severity: input.selfInitiated ? 2 : 4,
      title: input.selfInitiated
        ? "Device sign-in you say you started"
        : "A device somewhere is waiting for this code",
      detail: input.selfInitiated
        ? "Typing the code signs in the device that showed it to you. Check that the app name on the next screen matches what you launched."
        : "Typing a code here signs in whichever device asked for it. If a person, an email, a chat message or a website gave you the code, that device is theirs, and you are about to hand it your account. Passwords and MFA do not stop this, because you complete them yourself.",
      points: input.selfInitiated ? 20 : 62,
    });
    if (webInitiated && !input.selfInitiated) {
      add({
        id: "device-web-lure",
        kind: "flow",
        severity: 4,
        title: `You were sent here from ${initiator}`,
        detail:
          "Real device sign-ins start on the device itself (a TV, a console, a command-line tool), not from a link on a website.",
        points: 15,
      });
    }
  }

  if (req.flow === "admin-consent") {
    add({
      id: "admin-consent",
      kind: "flow",
      severity: 4,
      title: "This grants access for your whole organisation",
      detail:
        "An administrator approval gives the app these permissions for every user, not only for you. No one else will be asked.",
      points: 30,
    });
  }

  if (req.responseType && /\btoken\b/.test(req.responseType) && !isDevice) {
    add({
      id: "implicit-flow",
      kind: "flow",
      severity: 2,
      title: "Uses an outdated, leak-prone sign-in method",
      detail:
        "The access token is returned in the page address, where browser history and other scripts can see it. Modern apps do not do this.",
      points: 6,
    });
  }

  if (!isDevice && !req.hasState && !req.hasPkce && req.provider !== "discord") {
    add({
      id: "no-state",
      kind: "flow",
      severity: 1,
      title: "Missing a standard safety parameter",
      detail:
        "Well-built apps include a “state” value to protect the sign-in. Its absence suggests a hastily made app.",
      points: 3,
    });
  }

  // ── 4. Who is really asking ────────────────────────────────────────────────
  if (client?.kind === "first-party-cli" && !isDevice) {
    if (webInitiated) {
      add({
        id: "consentfix",
        kind: "identity",
        severity: 4,
        title: `A website is asking you to sign in to ${client.name}`,
        detail: `${client.name} is a real ${req.providerName} tool that you would normally start yourself on your own computer. ${initiator} started it for you. If the next page shows an error or a “localhost” address and you are asked to copy or paste it anywhere, stop: that address contains the key to your account.`,
        points: 42,
      });
    } else {
      add({
        id: "first-party-tool",
        kind: "identity",
        severity: 2,
        title: `This is ${client.name}, a real ${req.providerName} tool`,
        detail:
          "Continue only if you started it yourself a moment ago. Never copy the address of the page that follows to another person or website.",
        points: 12,
      });
    }
  }
  if (client?.kind === "abused-tool") {
    add({
      id: "abused-tool",
      kind: "identity",
      severity: 3,
      title: `${client.name} is often connected by attackers`,
      detail: `${client.note} If you did not choose to install it, deny this request.`,
      points: 25,
    });
  }

  if (!isDevice) {
    const sensitive = maxSeverity >= 2;
    switch (destination.kind) {
      case "free-hosting":
        add({
          id: "dest-free-hosting",
          kind: "identity",
          severity: sensitive ? 3 : 1,
          title: `Access is delivered to a free page: ${destination.host}`,
          detail:
            "Anyone can publish a page there in minutes without identifying themselves. Established apps receive access on their own domain.",
          points: sensitive ? 14 : 5,
        });
        break;
      case "ip":
        add({
          id: "dest-ip",
          kind: "identity",
          severity: 4,
          title: `Access is delivered to a bare IP address: ${destination.host}`,
          detail: "There is no named website behind this app, so there is no one to hold responsible.",
          points: 20,
        });
        break;
      case "insecure":
        add({
          id: "dest-insecure",
          kind: "identity",
          severity: 3,
          title: "Access is delivered over an unencrypted connection",
          detail: "Anyone on the network path could read the token as it is sent.",
          points: 15,
        });
        break;
      case "unknown":
        if (maxSeverity >= 3) {
          add({
            id: "dest-unknown",
            kind: "identity",
            severity: 1,
            title: `Bouncer has no record of ${destination.registrable}`,
            detail:
              "That is not proof of anything, but high-impact permissions deserve a known recipient. A deep check looks up how old this website is.",
            points: 4,
          });
        }
        break;
      default:
        break;
    }

    if (destination.host) {
      const use = brandInForeignHost(destination.host);
      if (use?.where === "domain") {
        add({
          id: "dest-lookalike",
          kind: "identity",
          severity: 4,
          title: `The destination imitates “${use.brand}” but is not theirs`,
          detail: `${destination.host} has “${use.brand}” in its registered name, yet it does not belong to that company. Look-alike addresses exist to be mistaken for the real thing.`,
          points: 30,
        });
      } else if (use?.where === "tenant") {
        add({
          id: "dest-lookalike-tenant",
          kind: "identity",
          severity: 3,
          title: `A free page that puts “${use.brand}” in its name`,
          detail: `${destination.host} is a free page anyone can create and name. Hobby projects do this, and so does phishing.`,
          points: 15,
        });
      } else if (use?.where === "subdomain") {
        add({
          id: "dest-brand-label",
          kind: "identity",
          severity: 1,
          title: `The address starts with “${use.brand}”, but the site is ${destination.registrable}`,
          detail: `Companies often name an integration this way. What matters is whether you trust ${destination.registrable}.`,
          points: 2,
        });
      }
      if (/(^|\.)xn--/.test(destination.host)) {
        add({
          id: "dest-punycode",
          kind: "identity",
          severity: 3,
          title: "The destination uses look-alike characters",
          detail:
            "The address contains characters from another alphabet that can look identical to ordinary letters.",
          points: 15,
        });
      }
    }

    const trustedDest = destination.kind === "first-party" || destination.kind === "well-known";
    if (appName && !trustedDest) {
      const brand = nameClaimsOfficial(appName, req.provider);
      if (brand) {
        add({
          id: "name-impersonation",
          kind: "identity",
          severity: 4,
          title: `Calls itself “${appName}”, but it is not from ${req.providerName}`,
          detail: `Anyone can type any name when registering an app. Access would go to ${destination.host ?? "an unknown destination"}, not to ${req.providerName}.`,
          points: 28,
        });
      } else if (TRUST_WORDS.test(appName) && maxSeverity >= 2) {
        add({
          id: "name-trust-words",
          kind: "identity",
          severity: 2,
          title: `The name “${appName}” leans on words meant to reassure`,
          detail:
            "Words like “security”, “verification” and “support” cost nothing to type and are common in consent-phishing apps.",
          points: 8,
        });
      }
    }
  }

  if (input.evidence?.domainAgeDays !== undefined && !isDevice) {
    const d = input.evidence.domainAgeDays;
    if (d < 30) {
      add({
        id: "domain-new",
        kind: "identity",
        severity: 4,
        title: `The destination website is only ${d} day${d === 1 ? "" : "s"} old`,
        detail: "Phishing sites are typically registered days before they are used. Established apps are not.",
        points: 22,
      });
    } else if (d < 180) {
      add({
        id: "domain-young",
        kind: "identity",
        severity: 2,
        title: `The destination website is ${Math.round(d / 30)} months old`,
        detail: "Young is not the same as malicious, but it means there is little track record.",
        points: 8,
      });
    } else if (d >= 730) {
      add({
        id: "domain-established",
        kind: "trust",
        severity: 0,
        title: `The destination website has existed for ${Math.floor(d / 365)} years`,
        detail: "A long track record does not make an app safe, but throwaway phishing sites do not have one.",
        points: -8,
      });
    }
  }
  if (input.evidence?.unverifiedPublisher && !isDevice) {
    add({
      id: "unverified",
      kind: "identity",
      severity: 3,
      title: `${req.providerName} has not verified who made this app`,
      detail: "The provider itself is telling you it could not confirm the developer's identity.",
      points: 10,
    });
  }

  // ── 5. Purpose ↔ power mismatch ────────────────────────────────────────────
  // One matching word is too little evidence to say what an app is for, and so too
  // little to say a permission does not fit it.
  const sureOfPurpose = category.method === "embedding" || (category.hits ?? 0) >= 2;
  const mismatched = scopes
    .filter((s) => sureOfPurpose && s.expectation === "unexpected" && s.severity >= 2)
    .sort((a, b) => b.severity - a.severity);
  let mismatchPoints = 0;
  mismatched.slice(0, 3).forEach((s) => {
    const want = s.severity >= 4 ? 16 : s.severity === 3 ? 10 : 4;
    const points = Math.max(0, Math.min(want, 30 - mismatchPoints));
    mismatchPoints += points;
    add({
      id: `mismatch-${s.scope}`,
      kind: "mismatch",
      severity: s.severity >= 3 ? 3 : 2,
      title: `Why would ${category.label} need to ${lowerFirst(s.title)}?`,
      detail: `Apps of this kind do not normally ask for this. ${s.abuse || s.detail}`,
      points,
    });
  });
  if (mismatched.length > 3) {
    add({
      id: "mismatch-more",
      kind: "mismatch",
      severity: 2,
      title: `${mismatched.length - 3} more permission${mismatched.length - 3 > 1 ? "s" : ""} that do not fit its purpose`,
      detail: "The more unrelated permissions an app collects, the less its stated purpose explains the request.",
      points: Math.max(0, Math.min(6, 30 - mismatchPoints)),
    });
  }

  // ── 6. AI-agent amplification ──────────────────────────────────────────────
  const tri = trifecta(caps);
  if (!isDevice && tri.complete) {
    const isAgent = category.id === "ai-assistant";
    add({
      id: "lethal-trifecta",
      kind: "agent",
      severity: isAgent ? 3 : 1,
      title: isAgent
        ? "One grant gives an AI agent the full “lethal trifecta”"
        : "This grant combines private data, outside content and a way to send data out",
      detail: isAgent
        ? `It could ${tri.privateData[0]}, it processes content strangers control (it could ${tri.untrustedInput[0]}), and it could ${tri.externalSink[0]}. Anyone who gets text in front of the agent, for example in an email, can try to steer it, and the agent would act with these permissions.`
        : `If this app is, or contains, an AI agent, a message from a stranger could instruct it to ${tri.externalSink[0]} using what it can read.`,
      points: isAgent ? 10 : 0,
    });
  }

  // ── 7. Score ───────────────────────────────────────────────────────────────
  let score = isDevice ? 0 : permissionPoints;
  for (const f of findings) score += f.points;

  const hardIdentityFlag = findings.some((f) => f.kind === "identity" && f.severity >= 3);
  const trusted =
    !isDevice &&
    !client &&
    !hardIdentityFlag &&
    (destination.kind === "well-known" || destination.kind === "first-party");
  if (trusted) {
    const before = score;
    score *= 0.6;
    add({
      id: "trusted-destination",
      kind: "trust",
      severity: 0,
      title: `Access goes to ${destination.registrable}, an established service`,
      detail:
        "The identity provider only delivers access to addresses the app's developer registered, so this is who really receives it.",
      points: Math.round(score - before),
    });
  }
  // A provider's own tool that nobody lured you into (no website started it) is the
  // ordinary case: VS Code or a command-line tool asking to sign in. It deserves a
  // "did you start this?" pause, not a refusal. (The hold-out sample of real requests
  // showed Bouncer blocking VS Code's own GitHub sign-in before this rule existed.)
  const ownToolNoLure = client?.kind === "first-party-cli" && !isDevice && !webInitiated && !hardIdentityFlag;
  if (ownToolNoLure) score = Math.min(score * 0.6, 48);

  if (!isDevice && req.flow === "authorize" && maxSeverity <= 1 && !hardIdentityFlag && !client && !blind) {
    score = Math.min(score, 12);
  }
  score = Math.max(0, Math.min(100, Math.round(score)));

  const g = grade(score);
  const verdict = VERDICTS[g];

  findings.sort((a, b) => b.severity - a.severity || b.points - a.points);

  // ── 8. Words ───────────────────────────────────────────────────────────────
  const powers = sorted.filter((s) => s.severity >= 1).slice(0, 3).map((s) => s.title);
  const topPowers = powers.length ? powers : ["Confirm who you are"];
  const top = findings.find((f) => f.kind !== "trust" && f.severity >= 3);

  let headline: string;
  if (isDevice) {
    headline = input.selfInitiated
      ? "Looks like a sign-in you started. Check the app name on the next screen."
      : "Stop. Only enter a code that you created yourself, seconds ago.";
  } else if (verdict === "block") {
    headline = `Don't allow this. ${top ? sentence(top.title) : `It could ${lowerFirst(topPowers[0])}.`}`;
  } else if (verdict === "danger") {
    headline = `High risk. ${top ? sentence(top.title) : `It could ${lowerFirst(topPowers[0])}.`}`;
  } else if (blind && verdict === "caution") {
    headline = "Read the screen carefully. Bouncer could not see the permission list.";
  } else if (verdict === "caution") {
    headline = `Think before allowing. This app could ${lowerFirst(topPowers[0])}.`;
  } else if (g === "A") {
    headline = maxSeverity === 0 ? "Low risk. This only signs you in." : "Low risk. Access is limited.";
  } else {
    headline = "A reasonable request. Know what you are granting.";
  }

  const revokeUrl = REVOKE_URLS[req.provider];
  const advice: string[] = [];
  if (isDevice && !input.selfInitiated) {
    advice.push("Do not type the code.");
    advice.push("Contact the sender through a different channel and ask why they need it.");
    advice.push(
      "Already entered it? Sign out of all sessions in your account's security settings and tell your IT team now.",
    );
  } else if (isDevice) {
    advice.push("Check that the app and location shown on the next screen match the device in front of you.");
    advice.push("Never enter a code that someone else sent you.");
  } else if (verdict === "block" || verdict === "danger") {
    advice.push("Choose Cancel or Deny. Nothing breaks when you say no.");
    if (mismatched[0]) {
      advice.push(`Ask: why would ${category.label} need to ${lowerFirst(mismatched[0].title)}?`);
    }
    if (findings.some((f) => f.kind === "identity" && f.severity >= 3)) {
      advice.push("If someone sent you this link, check with them through a different channel before doing anything.");
    }
    advice.push(
      `Already allowed it? Remove the app at ${revokeUrl}. Changing your password does not remove its access.`,
    );
  } else if (verdict === "caution") {
    advice.push("Allow only if you went looking for this app yourself and trust where the link came from.");
    if (req.provider === "google") {
      advice.push("Google lets you untick individual permissions on the consent screen. Give only what you need.");
    }
    advice.push(`You can remove its access later at ${revokeUrl}.`);
  } else {
    advice.push(`You can remove this app's access at any time at ${revokeUrl}.`);
  }

  return {
    request: req,
    appName,
    category,
    destination,
    scopes,
    findings,
    trifecta: tri,
    blast: blastRadius(caps, req.flow, req.offline, maxSeverity),
    score,
    grade: g,
    verdict,
    headline,
    advice,
    revokeUrl,
    topPowers,
  };
}
