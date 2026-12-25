/**
 * Bouncer benchmark: runs the engine over every labelled scenario and reports
 * how often its verdict matches the label, next to two simpler baselines.
 *
 *   pnpm bench            human-readable table
 *   pnpm bench --json     machine-readable results (written to bench/results.json)
 *
 * Read the numbers for what they are: the scenarios were written by the same
 * author as the engine, modelled on publicly documented campaigns. This is a
 * regression suite that shows the engine behaves as designed and that each
 * layer earns its place. It is not an independent measurement of real-world
 * detection rates.
 */
import { writeFileSync } from "node:fs";
import { analyze, analyzeRequest, parseOAuthUrl, UNKNOWN_CATEGORY, type Verdict } from "../src/core";
import { SCENARIOS, type Expect } from "../src/core/scenarios";

const TIER: Record<Verdict, Expect> = { allow: "allow", caution: "caution", danger: "deny", block: "deny" };
const warn = (e: Expect) => e !== "allow";

interface Row {
  id: string;
  expect: Expect;
  full: Expect;
  score: number;
  grade: string;
  noPurpose: Expect;
  severityOnly: Expect;
}

const rows: Row[] = SCENARIOS.map((s) => {
  const full = analyze(s)!;

  // Ablation 1: same engine without the purpose ↔ power layer and without context
  // (no app name, no initiating site, no "I started this", no evidence).
  const req = parseOAuthUrl(s.url)!;
  const bare = analyzeRequest(req, { category: UNKNOWN_CATEGORY });

  // Baseline: what a permission explainer does. Warn when any single permission is
  // high or critical, regardless of who asks or why. Device pages carry no
  // permissions, so this baseline has nothing to say about them.
  const maxSeverity = full.scopes.reduce((m, x) => Math.max(m, x.severity), 0);
  const severityOnly: Expect = maxSeverity >= 4 ? "deny" : maxSeverity >= 3 ? "caution" : "allow";

  return {
    id: s.id,
    expect: s.expect,
    full: TIER[full.verdict],
    score: full.score,
    grade: full.grade,
    noPurpose: TIER[bare.verdict],
    severityOnly,
  };
});

function metrics(pick: (r: Row) => Expect) {
  let tp = 0, fp = 0, tn = 0, fn = 0, exact = 0;
  for (const r of rows) {
    const got = pick(r);
    if (got === r.expect) exact++;
    if (warn(r.expect) && warn(got)) tp++;
    else if (!warn(r.expect) && warn(got)) fp++;
    else if (!warn(r.expect) && !warn(got)) tn++;
    else fn++;
  }
  // The costly mistakes: waving an attack through, or telling someone to refuse a safe request.
  const missedAttacks = rows.filter((r) => r.expect === "deny" && pick(r) === "allow").length;
  const blockedSafe = rows.filter((r) => r.expect === "allow" && pick(r) === "deny").length;
  return {
    exactTier: exact / rows.length,
    warnRecall: tp / (tp + fn || 1),
    falseAlarmRate: fp / (fp + tn || 1),
    missedAttacks,
    blockedSafe,
    counts: { tp, fp, tn, fn },
  };
}

const result = {
  scenarios: rows.length,
  labels: {
    allow: rows.filter((r) => r.expect === "allow").length,
    caution: rows.filter((r) => r.expect === "caution").length,
    deny: rows.filter((r) => r.expect === "deny").length,
  },
  full: metrics((r) => r.full),
  withoutPurposeAndContext: metrics((r) => r.noPurpose),
  severityOnlyBaseline: metrics((r) => r.severityOnly),
  rows,
};

if (process.argv.includes("--json")) {
  writeFileSync(new URL("./results.json", import.meta.url), JSON.stringify(result, null, 2) + "\n");
  console.log("wrote bench/results.json");
} else {
  const pct = (n: number) => `${(n * 100).toFixed(0)}%`.padStart(5);
  console.log(`\n${"scenario".padEnd(28)} ${"label".padEnd(8)} ${"bouncer".padEnd(8)} score  ${"no-context".padEnd(11)} severity-only`);
  console.log("─".repeat(84));
  for (const r of rows) {
    const mark = r.full === r.expect ? " " : "✗";
    console.log(
      `${r.id.padEnd(28)} ${r.expect.padEnd(8)} ${r.full.padEnd(8)} ${String(r.score).padStart(3)} ${r.grade} ${mark} ${r.noPurpose.padEnd(11)} ${r.severityOnly}`,
    );
  }
  console.log("─".repeat(84));
  const line = (name: string, m: ReturnType<typeof metrics>) =>
    console.log(
      `${name.padEnd(34)} exact tier ${pct(m.exactTier)}   warns on risky ${pct(m.warnRecall)}   false alarms ${pct(m.falseAlarmRate)}   attacks waved through ${m.missedAttacks}   safe apps refused ${m.blockedSafe}`,
    );
  console.log(`${rows.length} scenarios: ${result.labels.allow} allow · ${result.labels.caution} caution · ${result.labels.deny} deny\n`);
  line("Bouncer (full engine)", result.full);
  line("  without purpose + context", result.withoutPurposeAndContext);
  line("Baseline: permission severity only", result.severityOnlyBaseline);
  console.log();
}
