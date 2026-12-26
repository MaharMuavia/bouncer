import type { AppCategory, CapabilityId, Expectation } from "./types";

/**
 * Purpose ↔ power matching.
 *
 * The question a careful person asks on a consent screen is not "is this
 * permission dangerous?" but "does an app like this need it?". Full mailbox
 * access is normal for an email client and alarming for a PDF converter.
 *
 * Each category lists the capabilities that kind of app normally needs
 * (expected), sometimes needs (plausible), and everything else is unexpected.
 * The category itself is inferred from what the app says about itself, either
 * by the keyword matcher below or by the on-device embedding model, which
 * compares the text against each category's `description`.
 */
export interface CategoryDef {
  id: string;
  label: string;
  /** Natural-language description used as the embedding prototype. */
  description: string;
  keywords: string[];
  expected: CapabilityId[];
  plausible: CapabilityId[];
}

export const CATEGORIES: CategoryDef[] = [
  {
    id: "email",
    label: "an email app",
    description:
      "An email client or inbox tool that reads, organises, sends and tracks email messages, newsletters and mail merges.",
    keywords: ["email client", "inbox", "mailbox", "mail app", "email app", "mail merge", "newsletter", "email tracking", "unsubscribe", "email"],
    expected: ["mail.read", "mail.send", "mail.modify", "contacts.read", "offline"],
    plausible: ["mail.settings", "calendar.read", "calendar.write", "contacts.write", "files.app"],
  },
  {
    id: "calendar",
    label: "a scheduling app",
    description:
      "A calendar and scheduling tool for booking appointments, finding meeting times and sharing availability.",
    keywords: ["calendar", "scheduling", "schedule", "booking", "appointment", "availability", "meeting times", "planner"],
    expected: ["calendar.read", "calendar.write", "offline"],
    plausible: ["contacts.read", "mail.send", "files.app"],
  },
  {
    id: "meetings",
    label: "a meetings app",
    description:
      "A video conferencing, webinar or meeting-recording tool that joins calls, records them and writes meeting notes.",
    keywords: ["video call", "video conferencing", "webinar", "meeting notes", "notetaker", "note taker", "meeting recorder", "transcription", "conference", "meetings"],
    expected: ["calendar.read", "calendar.write", "offline"],
    plausible: ["contacts.read", "files.app", "chat.send", "mail.send"],
  },
  {
    id: "documents",
    label: "a document tool",
    description:
      "A document utility that converts, edits, compresses, merges or signs PDF, Word and other files.",
    keywords: ["pdf", "convert", "converter", "document", "e-sign", "esign", "signature", "compress", "merge files", "resume", "cv builder", "word document", "editor", "viewer"],
    expected: ["files.app"],
    plausible: ["files.read", "files.write", "offline"],
  },
  {
    id: "storage",
    label: "a backup or sync tool",
    description:
      "A backup, sync, migration or file-transfer tool that copies files, photos or mail between cloud accounts.",
    keywords: ["backup", "back up", "sync", "storage", "transfer", "migrate", "migration", "cloud drive", "archive"],
    expected: ["files.read", "files.write", "offline"],
    plausible: ["photos.read", "mail.read", "contacts.read", "calendar.read", "notes.read", "files.app"],
  },
  {
    id: "productivity",
    label: "a productivity app",
    description:
      "A productivity tool for notes, to-do lists, tasks, project management, wikis and team planning.",
    keywords: ["notes", "to-do", "todo", "tasks", "project management", "kanban", "wiki", "workspace", "productivity", "planning", "whiteboard"],
    expected: ["files.app", "notes.read", "notes.write", "calendar.read"],
    plausible: ["calendar.write", "contacts.read", "files.read", "offline", "chat.send", "directory.read"],
  },
  {
    id: "ai-assistant",
    label: "an AI assistant",
    description:
      "An AI assistant, AI agent, copilot or chatbot that summarises, drafts, answers questions and automates tasks across your accounts.",
    keywords: ["ai assistant", "ai agent", "agent", "copilot", "chatbot", "gpt", "llm", "summarize", "summarise", "summarizer", "automation", "ai-powered", "artificial intelligence", "assistant", "ai"],
    expected: ["files.app", "offline"],
    plausible: [
      "mail.read", "mail.send", "mail.modify", "files.read", "files.write", "calendar.read", "calendar.write",
      "contacts.read", "notes.read", "notes.write", "chat.read", "chat.send", "code.read", "code.write",
    ],
  },
  {
    id: "crm",
    label: "a sales or CRM tool",
    description:
      "A CRM, sales outreach or customer-support tool that tracks leads, contacts and conversations with customers.",
    keywords: ["crm", "sales", "leads", "pipeline", "outreach", "customer support", "helpdesk", "prospecting", "cold email"],
    expected: ["mail.send", "contacts.read", "calendar.read", "offline"],
    plausible: ["mail.read", "mail.modify", "contacts.write", "calendar.write", "files.app"],
  },
  {
    id: "developer",
    label: "a developer tool",
    description:
      "A developer tool for code hosting, continuous integration, deployment, code review, monitoring or cloud infrastructure.",
    keywords: ["developer", "deploy", "deployment", "ci/cd", "continuous integration", "code review", "git", "repository", "hosting", "ide", "devops", "pipeline", "cli", "terminal", "sdk", "api"],
    expected: ["code.read"],
    plausible: ["code.write", "code.ci", "directory.read", "cloud.manage", "offline", "store.publish"],
  },
  {
    id: "design",
    label: "a design or media app",
    description: "A design, photo-editing, video-editing or presentation tool for creating visual content.",
    keywords: ["design", "photo editor", "video editor", "graphics", "presentation", "slides", "logo", "image", "thumbnail"],
    expected: ["files.app"],
    plausible: ["files.read", "photos.read", "media.manage", "offline"],
  },
  {
    id: "community",
    label: "a community bot",
    description:
      "A community bot or moderation tool for chat servers that welcomes members, assigns roles and posts announcements.",
    keywords: ["bot", "moderation", "server", "community", "roles", "welcome", "announcements", "discord bot", "slack app"],
    expected: ["community.join", "chat.send", "directory.read"],
    plausible: ["community.admin", "chat.read", "offline"],
  },
  {
    id: "games",
    label: "a game or giveaway",
    description: "A game, quiz, giveaway, rewards or entertainment app played for fun or prizes.",
    keywords: ["game", "quiz", "giveaway", "free nitro", "rewards", "prize", "play", "spin", "gift", "skins", "airdrop"],
    expected: [],
    plausible: ["directory.read"],
  },
  {
    id: "education",
    label: "a learning app",
    description:
      "An education app for classrooms, courses, homework, flashcards, grading and studying.",
    keywords: ["classroom", "course", "student", "teacher", "homework", "learning", "study", "flashcards", "grading", "school", "tutor", "lesson"],
    expected: ["education.read", "files.app"],
    plausible: ["calendar.read", "calendar.write", "files.read", "directory.read"],
  },
  {
    id: "finance",
    label: "a finance tool",
    description: "A finance tool for invoices, accounting, expenses, receipts, payroll and taxes.",
    keywords: ["invoice", "invoicing", "accounting", "expenses", "receipts", "payroll", "tax", "bookkeeping", "budget"],
    expected: ["files.app"],
    plausible: ["mail.send", "mail.read", "contacts.read", "calendar.read", "offline", "files.read"],
  },
  {
    id: "marketing",
    label: "a marketing tool",
    description:
      "A marketing tool for website analytics, SEO, advertising campaigns and scheduling social-media or video posts.",
    keywords: ["analytics", "seo", "ads", "advertising", "campaign", "social media", "scheduler", "youtube", "channel", "marketing", "growth"],
    expected: ["analytics.read", "ads.manage", "media.manage"],
    plausible: ["offline", "files.app"],
  },
  {
    id: "security",
    label: "a security or verification tool",
    description:
      "An app that says it will verify, secure, protect, scan, clean up, unlock or update your account.",
    keywords: ["security", "verify", "verification", "protect", "protection", "antivirus", "vpn", "cleaner", "scan", "unlock", "account update", "upgrade", "captcha", "authenticator", "compliance"],
    expected: [],
    plausible: ["directory.read"],
  },
  {
    id: "forms",
    label: "a forms or survey tool",
    description: "A tool for building forms, surveys, polls and collecting responses.",
    keywords: ["form", "forms", "survey", "poll", "questionnaire", "responses"],
    expected: ["files.app"],
    plausible: ["files.read", "files.write", "mail.send", "contacts.read", "offline"],
  },
];

const BY_ID = new Map(CATEGORIES.map((c) => [c.id, c]));

export const UNKNOWN_CATEGORY: AppCategory = {
  id: "unknown",
  label: "an app Bouncer could not categorise",
  confidence: 0,
  method: "none",
};

function countMatches(haystack: string, needle: string): number {
  const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Tolerate simple word endings: "lesson" also matches "lessons", "convert" matches "converting".
  const re = new RegExp(`(^|[^a-z0-9])${escaped}(?:s|es|ing|ed)?(?=$|[^a-z0-9])`, "g");
  return (haystack.match(re) ?? []).length;
}

/** Keyword matcher: always available, no model download. */
export function inferCategoryLexical(text: string | undefined): AppCategory {
  const t = (text ?? "").toLowerCase();
  if (!t.trim()) return UNKNOWN_CATEGORY;

  let best: { def: CategoryDef; score: number } | undefined;
  let second = 0;
  for (const def of CATEGORIES) {
    let score = 0;
    for (const kw of def.keywords) {
      const n = countMatches(t, kw);
      // Multi-word phrases are stronger evidence than single words.
      if (n) score += n * (kw.includes(" ") ? 2 : 1);
    }
    if (!best || score > best.score) {
      second = best?.score ?? 0;
      best = { def, score };
    } else if (score > second) {
      second = score;
    }
  }
  if (!best || best.score === 0) return UNKNOWN_CATEGORY;
  const confidence = Math.min(1, best.score / (best.score + second + 1));
  return { id: best.def.id, label: best.def.label, confidence, method: "lexical", hits: best.score };
}

export function categoryById(id: string): CategoryDef | undefined {
  return BY_ID.get(id);
}

/** Does an app of this category normally need this capability? */
export function expectationFor(category: AppCategory, capId: CapabilityId): Expectation {
  if (capId === "identity.basic" || capId === "identity.email" || capId === "app.own") return "expected";
  // Without a known purpose there is nothing to compare against.
  if (category.method === "none") return "plausible";
  const def = BY_ID.get(category.id);
  if (!def) return "plausible";
  if (def.expected.includes(capId)) return "expected";
  if (def.plausible.includes(capId) || capId === "unknown" || capId === "offline") return "plausible";
  return "unexpected";
}

/** A scope is as unexpected as its most unexpected capability. */
export function scopeExpectation(category: AppCategory, caps: CapabilityId[]): Expectation {
  let worst: Expectation = "expected";
  for (const c of caps) {
    const e = expectationFor(category, c);
    if (e === "unexpected") return "unexpected";
    if (e === "plausible") worst = "plausible";
  }
  return worst;
}
