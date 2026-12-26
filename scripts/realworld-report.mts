/**
 * Reality check, step 2: run Bouncer over the real requests collected by
 * realworld-collect.mts.
 *
 * These requests have no labels, so this does not produce an accuracy figure.
 * It answers three questions a hand-written benchmark cannot:
 *   1. Coverage  – how many of the permissions real apps ask for does the
 *                  knowledge base recognise?
 *   2. Noise     – how often would Bouncer interrupt someone? A guard that
 *                  cries wolf on every sign-in gets switched off.
 *   3. Judgement – when it does say "don't allow", is the reason defensible?
 *                  (Printed for manual review.)
 *
 *   npx tsx scripts/realworld-report.mts            summary and flagged cases
 *   npx tsx scripts/realworld-report.mts --json     also writes bench/realworld-results.json
 */
import { readFileSync, writeFileSync } from "node:fs";
import { analyze, type Verdict } from "../src/core";

interface RealRequest {
  provider: string;
  url: string;
  startHost?: string;
  scannedOn: string;
}

const IN = process.env.IN ?? "bench/realworld-requests.json";
const data = JSON.parse(readFileSync(IN, "utf8")) as {
  source: string;
  collectedOn: string;
  scansRead: number;
  requests: RealRequest[];
};

/** What the extension derives from the sending site's address when it has nothing better. */
function hostWords(h: string | undefined): string {
  if (!h) return "";
  return h
    .split(".")
    .slice(0, -1)
    .join(" ")
    .replace(/[^a-z]+/gi, " ")
    .replace(/\b(www|app|web|api|auth|login|pages|accounts|dashboard|admin|cloud|dash|users|identity)\b/gi, " ")
    .trim();
}

const VERDICTS: Verdict[] = ["allow", "caution", "danger", "block"];
const tally = () => ({ allow: 0, caution: 0, danger: 0, block: 0 }) as Record<Verdict, number>;

const all = data.requests.map((c) => {
  const r = analyze({ url: c.url, purposeText: hostWords(c.startHost), initiatorHost: c.startHost })!;
  return { c, r, max: r.scopes.reduce((m, s) => Math.max(m, s.severity), 0) };
});
// Google (and now and then Discord) drop the permission list from the address after the
// first redirect. A scan that only saw the later page cannot show what was asked for.
// The extension does not have this problem, because it reads the first request. These
// rows say nothing about Bouncer's judgement, so they are counted apart.
const blind = all.filter(({ r }) => r.findings.some((f) => f.id === "no-scopes-visible"));
const rows = all.filter((x) => !blind.includes(x));

const overall = tally();
const byProvider: Record<string, Record<Verdict, number>> = {};
const identityOnly = tally();
const scopeSeen = new Map<string, { n: number; known: boolean; provider: string }>();
const destKinds: Record<string, number> = {};
let occurrences = 0;
let recognised = 0;

for (const { c, r, max } of rows) {
  overall[r.verdict]++;
  (byProvider[c.provider] ??= tally())[r.verdict]++;
  if (max === 0) identityOnly[r.verdict]++;
  destKinds[r.destination.kind] = (destKinds[r.destination.kind] ?? 0) + 1;
  for (const s of r.scopes) {
    occurrences++;
    if (s.known) recognised++;
    const k = `${c.provider}:${s.scope.toLowerCase()}`;
    const e = scopeSeen.get(k) ?? { n: 0, known: s.known, provider: c.provider };
    e.n++;
    scopeSeen.set(k, e);
  }
}

const pct = (n: number, d: number) => (d ? `${((n / d) * 100).toFixed(0)}%` : "–");
const line = (name: string, t: Record<Verdict, number>) => {
  const n = VERDICTS.reduce((a, v) => a + t[v], 0);
  return `${name.padEnd(26)} ${String(n).padStart(4)}   allow ${String(t.allow).padStart(3)} (${pct(t.allow, n).padStart(4)})   caution ${String(t.caution).padStart(3)}   danger ${String(t.danger).padStart(3)}   block ${String(t.block).padStart(3)}`;
};

const distinct = [...scopeSeen.values()];
const unknownList = [...scopeSeen.entries()].filter(([, v]) => !v.known).sort((a, b) => b[1].n - a[1].n);

console.log(`\nReal requests: ${rows.length} distinct with a visible permission list, from ${data.scansRead} scans (${data.source}, collected ${data.collectedOn})`);
console.log(`(${blind.length} more named an app but not its permissions and are left out: ${Object.entries(blind.reduce<Record<string, number>>((m, x) => ((m[x.c.provider] = (m[x.c.provider] ?? 0) + 1), m), {})).map(([k, v]) => `${k} ${v}`).join(", ") || "none"})\n`);
console.log("1. COVERAGE");
console.log(`   permissions seen: ${occurrences} uses of ${distinct.length} distinct permissions`);
console.log(`   recognised:       ${recognised} of ${occurrences} uses (${pct(recognised, occurrences)}), ${distinct.filter((d) => d.known).length} of ${distinct.length} distinct (${pct(distinct.filter((d) => d.known).length, distinct.length)})`);
console.log(`   most common unrecognised: ${unknownList.slice(0, 14).map(([k, v]) => `${k.split(":").slice(1).join(":").replace("https://www.googleapis.com/auth/", "")} ×${v.n}`).join(", ") || "none"}`);
console.log("\n2. NOISE (how often Bouncer would interrupt)");
console.log("   " + line("all requests", overall));
for (const [p, t] of Object.entries(byProvider)) console.log("   " + line(`  ${p}`, t));
console.log("   " + line("sign-in only (identity)", identityOnly));
console.log(`   destinations: ${Object.entries(destKinds).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(" · ")}`);

const flagged = rows.filter(({ r }) => r.verdict === "block" || r.verdict === "danger").sort((a, b) => b.r.score - a.r.score);
const show = Number(process.env.SHOW ?? 25);
console.log(`\n3. JUDGEMENT: the ${Math.min(show, flagged.length)} highest-risk verdicts of ${flagged.length}, for manual review`);
for (const { c, r } of flagged.slice(0, show)) {
  console.log(`   ${r.grade} ${String(r.score).padStart(3)}  ${c.provider.padEnd(9)} → ${(r.destination.host ?? "(no return address)").slice(0, 44).padEnd(44)} from ${c.startHost ?? "?"}`);
  console.log(`          could: ${r.topPowers.join("; ").slice(0, 110)}`);
  console.log(`          why:   ${r.findings.filter((f) => f.points > 0).slice(0, 3).map((f) => f.title).join(" | ").slice(0, 150)}`);
}
console.log();

if (process.argv.includes("--json")) {
  writeFileSync(
    IN.replace(/requests\.json$|\.json$/, (m) => (m === "requests.json" ? "results.json" : "-results.json")),
    JSON.stringify(
      {
        source: data.source,
        collectedOn: data.collectedOn,
        requests: rows.length,
        leftOutNoPermissionList: blind.length,
        coverage: { uses: occurrences, recognisedUses: recognised, distinct: distinct.length, recognisedDistinct: distinct.filter((d) => d.known).length },
        unrecognised: unknownList.map(([k, v]) => ({ permission: k, uses: v.n })),
        verdicts: overall,
        byProvider,
        identityOnly,
        destinations: destKinds,
      },
      null,
      2,
    ) + "\n",
  );
  console.log("wrote results next to " + IN);
}
