"use client";

import { useEffect, useState } from "react";
import { usePurposeModel } from "@/ai/usePurposeModel";
import { analyze, type AppCategory, type Verdict } from "@/core";
import { SCENARIOS, type Expect } from "@/core/scenarios";

const TIER: Record<Verdict, Expect> = { allow: "allow", caution: "caution", danger: "deny", block: "deny" };
const COLOR: Record<Expect, string> = { allow: "var(--ok)", caution: "var(--think)", deny: "var(--deny)" };

interface Row {
  id: string;
  title: string;
  expect: Expect;
  keyword: { tier: Expect; category: string; score: number };
  model?: { tier: Expect; category: string; score: number };
}

const text = (s: (typeof SCENARIOS)[number]) => [s.appName, s.purposeText].filter(Boolean).join(". ").trim();

export function BenchRunner() {
  const model = usePurposeModel();
  const [rows, setRows] = useState<Row[]>(() =>
    SCENARIOS.map((s) => {
      const r = analyze(s)!;
      return {
        id: s.id,
        title: s.title,
        expect: s.expect,
        keyword: { tier: TIER[r.verdict], category: r.category.method === "none" ? "—" : r.category.id, score: r.score },
      };
    }),
  );
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (model.status !== "ready" || done) return;
    let cancelled = false;
    (async () => {
      const out: Row[] = [];
      for (const s of SCENARIOS) {
        const t = text(s);
        const category: AppCategory | null = t ? await model.classify(t) : null;
        // Exactly what the link checker does: use the model's answer when it has one.
        const r = analyze({ ...s, category: category ?? undefined })!;
        const k = analyze(s)!;
        out.push({
          id: s.id,
          title: s.title,
          expect: s.expect,
          keyword: { tier: TIER[k.verdict], category: k.category.method === "none" ? "—" : k.category.id, score: k.score },
          model: {
            tier: TIER[r.verdict],
            category: category ? `${category.id} ${Math.round(category.confidence * 100)}%` : `(${r.category.method === "none" ? "—" : r.category.id})`,
            score: r.score,
          },
        });
      }
      if (!cancelled) {
        setRows(out);
        setDone(true);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model.status, done]);

  const total = rows.length;
  const kwRight = rows.filter((r) => r.keyword.tier === r.expect).length;
  const mdRight = rows.filter((r) => r.model?.tier === r.expect).length;
  const mdMissed = rows.filter((r) => r.expect === "deny" && r.model?.tier === "allow").length;
  const mdRefused = rows.filter((r) => r.expect === "allow" && r.model?.tier === "deny").length;

  return (
    <div className="mt-8">
      <dl className="grid gap-px bg-line sm:grid-cols-3" data-bench-summary>
        <div className="bg-ink p-5">
          <dt className="kicker">Keyword matcher</dt>
          <dd className="display mt-1 text-[2.8rem] text-hi" data-bench="keyword">
            {kwRight}/{total}
          </dd>
        </div>
        <div className="bg-ink p-5">
          <dt className="kicker">On-device model</dt>
          <dd className="display mt-1 text-[2.8rem] text-hi" data-bench="model">
            {done ? `${mdRight}/${total}` : model.status === "error" ? "unavailable" : `loading ${model.progress}%`}
          </dd>
        </div>
        <div className="bg-ink p-5">
          <dt className="kicker">With the model: attacks let through · safe apps refused</dt>
          <dd className="display mt-1 text-[2.8rem] text-hi" data-bench="errors">
            {done ? `${mdMissed} · ${mdRefused}` : "—"}
          </dd>
        </div>
      </dl>

      <div className="panel mt-6 overflow-x-auto">
        <table className="w-full border-collapse text-left text-[0.86rem]">
          <thead>
            <tr className="mono text-[0.64rem] uppercase tracking-[0.12em] text-fog">
              <th className="px-4 py-3 font-medium">Scenario</th>
              <th className="px-3 py-3 font-medium">Label</th>
              <th className="px-3 py-3 font-medium">Keywords</th>
              <th className="px-3 py-3 font-medium">Category</th>
              <th className="px-3 py-3 font-medium">Model</th>
              <th className="px-3 py-3 font-medium">Category</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className="border-t border-line" data-bench-row={r.id}>
                <td className="px-4 py-2">{r.title}</td>
                <td className="mono px-3 py-2 text-[0.72rem]" style={{ color: COLOR[r.expect] }}>
                  {r.expect}
                </td>
                <td className="mono px-3 py-2 text-[0.72rem]">
                  <span style={{ color: r.keyword.tier === r.expect ? COLOR[r.keyword.tier] : "var(--bone)" }}>
                    {r.keyword.tier === r.expect ? "✓" : "✗"} {r.keyword.tier}
                  </span>{" "}
                  <span className="text-fog">{r.keyword.score}</span>
                </td>
                <td className="mono px-3 py-2 text-[0.72rem] text-fog">{r.keyword.category}</td>
                <td className="mono px-3 py-2 text-[0.72rem]">
                  {r.model ? (
                    <>
                      <span style={{ color: r.model.tier === r.expect ? COLOR[r.model.tier] : "var(--bone)" }}>
                        {r.model.tier === r.expect ? "✓" : "✗"} {r.model.tier}
                      </span>{" "}
                      <span className="text-fog">{r.model.score}</span>
                    </>
                  ) : (
                    <span className="text-fog">…</span>
                  )}
                </td>
                <td className="mono px-3 py-2 text-[0.72rem] text-fog">{r.model?.category ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
