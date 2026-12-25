import type { AttackPath, CapabilityId, FlowKind, Severity } from "./types";

/**
 * Blast radius: turns a set of capabilities into the concrete things an
 * attacker would do with them, in order. Abstract warnings ("this app can read
 * your mail") do not change behaviour; a short story of the first hour after
 * clicking Allow does.
 */
interface Rule {
  id: string;
  title: string;
  severity: Severity;
  /** All of these must be present. */
  all: CapabilityId[];
  /** At least one of these must be present (if given). */
  any?: CapabilityId[];
  steps: (has: (c: CapabilityId) => boolean) => string[];
  impact: string;
}

const RULES: Rule[] = [
  {
    id: "account-takeover-chain",
    title: "Take over your other accounts through your inbox",
    severity: 4,
    all: ["mail.read"],
    steps: (has) => [
      "Clicks “Forgot password” on your bank, shopping and social accounts.",
      "Reads the reset links as they arrive in your inbox.",
      has("mail.modify")
        ? "Deletes the reset emails and security alerts so you never see them."
        : "Leaves the alerts unread among your other mail.",
      "Signs in to those accounts with new passwords.",
    ],
    impact: "Every account that uses this email address for password resets.",
  },
  {
    id: "silent-forwarding",
    title: "Hide inside your mailbox with a forwarding rule",
    severity: 4,
    all: ["mail.settings"],
    steps: () => [
      "Creates a mail rule that forwards a copy of matching messages to an outside address.",
      "Adds a second rule that moves security alerts and replies about money straight to the bin.",
      "Keeps receiving your mail even after the app is removed, until the rule itself is deleted.",
    ],
    impact: "Ongoing access to your conversations, invisible in normal use.",
  },
  {
    id: "impersonation",
    title: "Send messages as you to people who trust you",
    severity: 3,
    all: [],
    any: ["mail.send", "chat.send"],
    steps: (has) => [
      has("contacts.read") || has("directory.read")
        ? "Pulls the list of everyone you know."
        : "Collects addresses from your recent conversations.",
      "Sends each of them a message from your real account: a changed bank detail, an urgent favour, or this same link.",
      "Replies land in your account, so the conversation looks completely genuine.",
    ],
    impact: "Friends, family and coworkers lose money or approve the same app, and it spreads from your name.",
  },
  {
    id: "data-theft",
    title: "Copy your files",
    severity: 3,
    all: ["files.read"],
    steps: () => [
      "Searches your storage for words like “passport”, “password”, “tax” and “bank”.",
      "Downloads everything it finds, including files other people shared with you.",
      "Uses the documents for identity fraud or sells them.",
    ],
    impact: "ID scans, financial records, contracts and anything shared with you.",
  },
  {
    id: "ransom",
    title: "Hold your files hostage",
    severity: 4,
    all: ["files.write"],
    steps: () => [
      "Downloads a copy of your files.",
      "Overwrites or deletes the originals, or shares them publicly.",
      "Demands payment to restore them or to keep them private.",
    ],
    impact: "Loss of your documents, or public exposure of them.",
  },
  {
    id: "calendar-lure",
    title: "Plant convincing invites in calendars",
    severity: 2,
    all: ["calendar.write"],
    steps: () => [
      "Reads who you usually meet.",
      "Sends a meeting invite from your calendar with a malicious link as the “agenda”.",
      "The invite appears in their calendar automatically, from you.",
    ],
    impact: "People who trust your invitations.",
  },
  {
    id: "stalking",
    title: "Know where you are and when you are away",
    severity: 2,
    all: [],
    any: ["calendar.read", "health.read"],
    steps: () => [
      "Reads your upcoming events, travel and routines.",
      "Learns when your home is empty and where you will be.",
    ],
    impact: "Your physical safety and privacy.",
  },
  {
    id: "contact-harvest",
    title: "Target the people you know",
    severity: 2,
    all: ["contacts.read"],
    steps: () => [
      "Exports names, phone numbers and email addresses of your contacts.",
      "Uses your name to make scam messages to them believable (“Hi, it's me, I have a new number”).",
    ],
    impact: "Your family and friends.",
  },
  {
    id: "supply-chain",
    title: "Poison software that other people run",
    severity: 4,
    all: [],
    any: ["code.ci", "store.publish"],
    steps: (has) => [
      has("code.ci")
        ? "Edits a build workflow so that it prints your stored secrets: deploy keys, cloud credentials, signing keys."
        : "Uploads a new version of your published software containing hidden code.",
      "Uses those secrets or that update to reach your users and your servers.",
      "Everyone who installs or updates your software runs the attacker's code.",
    ],
    impact: "Your users, your infrastructure and your reputation.",
  },
  {
    id: "code-theft",
    title: "Steal or sabotage your code",
    severity: 3,
    all: [],
    any: ["code.read", "code.write", "code.admin"],
    steps: (has) => [
      "Clones every private repository you can reach.",
      "Searches the history for passwords and API keys that were ever committed.",
      has("code.admin")
        ? "Adds its own SSH key or deletes repositories."
        : has("code.write")
          ? "Pushes a small, hard-to-notice change."
          : "Keeps a copy of everything.",
    ],
    impact: "Private source code and every secret stored in it.",
  },
  {
    id: "cloud-bill",
    title: "Run up your cloud bill and read your cloud data",
    severity: 4,
    all: ["cloud.manage"],
    steps: () => [
      "Lists every project, database and storage bucket.",
      "Copies the data and any stored credentials.",
      "Starts large servers for crypto-mining, billed to you.",
    ],
    impact: "Your cloud data and a bill that can reach thousands within days.",
  },
  {
    id: "org-takeover",
    title: "Take control of your organisation",
    severity: 4,
    all: [],
    any: ["admin.security", "directory.write"],
    steps: () => [
      "Creates a new account or adds its own sign-in method to an existing one.",
      "Gives that account administrator rights.",
      "Turns off the alerts and policies that would reveal it.",
    ],
    impact: "Every account and all data in the organisation.",
  },
  {
    id: "chat-snooping",
    title: "Read private conversations",
    severity: 3,
    all: ["chat.read"],
    steps: () => [
      "Reads your direct messages and private channels.",
      "Searches them for passwords, links and files people pasted.",
    ],
    impact: "Private conversations and anything shared in them.",
  },
  {
    id: "community-raid",
    title: "Use your account or server for scams",
    severity: 3,
    all: [],
    any: ["community.admin", "community.join"],
    steps: (has) =>
      has("community.admin")
        ? [
            "Uses the bot's server permissions to message every member.",
            "Posts a scam link from a trusted-looking bot, then bans moderators or deletes channels.",
          ]
        : [
            "Adds your account to servers you never chose.",
            "Your name there lends credibility to scams aimed at other members.",
          ],
    impact: "Your community and your reputation in it.",
  },
  {
    id: "channel-hijack",
    title: "Hijack your channel or ad account",
    severity: 3,
    all: [],
    any: ["media.manage", "ads.manage"],
    steps: (has) => [
      has("ads.manage")
        ? "Launches scam advertising campaigns paid for by your saved payment method."
        : "Renames your channel, hides your videos and starts a scam livestream.",
      "Your audience sees the scam coming from an account they trust.",
    ],
    impact: "Your audience, your money and the account itself.",
  },
  {
    id: "notes-secrets",
    title: "Find the secrets in your notes",
    severity: 2,
    all: ["notes.read"],
    steps: () => [
      "Searches your notes for PINs, recovery codes and passwords.",
      "Uses them to get past two-factor checks on other accounts.",
    ],
    impact: "Anything you ever wrote down “just for yourself”.",
  },
  {
    id: "persistent-script",
    title: "Leave code running inside your account",
    severity: 3,
    all: ["script.run"],
    steps: () => [
      "Installs a script that runs on a timer with your permissions.",
      "The script keeps sending data out after the app itself is removed.",
    ],
    impact: "Long-term, hard-to-find access.",
  },
  {
    id: "identity-fraud",
    title: "Build a profile for identity fraud",
    severity: 2,
    all: [],
    any: ["identity.sensitive", "photos.read", "education.read"],
    steps: () => [
      "Collects your birthday, phone number, address or photos.",
      "Combines them to pass “verify your identity” questions or to impersonate you.",
    ],
    impact: "Your identity.",
  },
];

const DEVICE_PATH: AttackPath = {
  id: "device-code-takeover",
  title: "Sign their device in to your account",
  severity: 4,
  steps: [
    "The attacker starts a sign-in on their own computer and receives a short code.",
    "They send you that code with a story: a meeting to join, a document to open, a security check.",
    "You type it into the real sign-in page and approve with your password and MFA.",
    "Their computer is now signed in as you. No password was stolen, so nothing looks wrong.",
  ],
  impact: "Full access to your account from the attacker's device, often for weeks.",
};

const PERSIST_PATH: AttackPath = {
  id: "survives-password-change",
  title: "Stay in after you change your password",
  severity: 3,
  steps: [
    "You notice something odd and change your password.",
    "The app's access does not depend on your password, so it keeps working.",
    "It only stops when you remove the app from your account's connected-apps list.",
  ],
  impact: "False sense of safety after a password reset.",
};

export function blastRadius(caps: Set<CapabilityId>, flow: FlowKind, offline: boolean, maxSeverity: Severity): AttackPath[] {
  const has = (c: CapabilityId) => caps.has(c);
  const out: AttackPath[] = [];
  if (flow === "device") out.push(DEVICE_PATH);
  for (const r of RULES) {
    if (!r.all.every(has)) continue;
    if (r.any && !r.any.some(has)) continue;
    if (!r.any && r.all.length === 0) continue;
    out.push({ id: r.id, title: r.title, severity: r.severity, steps: r.steps(has), impact: r.impact });
  }
  if (offline && maxSeverity >= 3) out.push(PERSIST_PATH);
  return out.sort((a, b) => b.severity - a.severity);
}
