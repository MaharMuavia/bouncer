"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { ConsentMock } from "@/components/ConsentMock";
import { ReportSlip } from "@/components/ReportSlip";
import { analyze } from "@/core";
import { scenarioById, type Scenario } from "@/core/scenarios";

/** Ordered for pacing: an easy start, attacks and look-alike safe requests interleaved. */
const ORDER = [
  "duolingo-signin",
  "google-docs-worm",
  "zoom-calendar",
  "pdf-converter-gmail",
  "ms-device-code-lure",
  "github-cli-device-self",
  "ms-security-update-bec",
  "superhuman-gmail",
  "inbox-ai-agent",
  "github-security-alert",
  "ms-consentfix",
  "discord-nitro-giveaway",
];

type Choice = "allow" | "deny";

function isCorrect(s: Scenario, c: Choice): boolean {
  if (s.expect === "caution") return true;
  return s.expect === c;
}

const CODE = /\b([A-Z0-9]{4}-[A-Z0-9]{4})\b/;

export function Trainer() {
  const rounds = useMemo(() => ORDER.map((id) => scenarioById(id)!).filter(Boolean), []);
  const [i, setI] = useState(0);
  const [answers, setAnswers] = useState<Choice[]>([]);

  const done = i >= rounds.length;
  const s = rounds[Math.min(i, rounds.length - 1)];
  const report = useMemo(() => analyze(s)!, [s]);
  const answer = answers[i];
  const revealed = answer !== undefined;

  function choose(c: Choice) {
    if (revealed) return;
    setAnswers((a) => [...a, c]);
  }

  if (done) {
    const attacks = rounds.filter((r) => r.expect === "deny");
    const safe = rounds.filter((r) => r.expect === "allow");
    const caught = attacks.filter((r) => answers[rounds.indexOf(r)] === "deny").length;
    const letIn = attacks.length - caught;
    const refused = safe.filter((r) => answers[rounds.indexOf(r)] === "deny").length;
    const score = rounds.filter((r, k) => isCorrect(r, answers[k])).length;
    return (
      <div className="mt-10 grid gap-10 lg:grid-cols-[1fr_1fr]">
        <div>
          <p className="kicker">Your result</p>
          <p className="display mt-2 text-[clamp(5rem,16vw,11rem)] text-hi">
            {score}
            <span className="text-line">/{rounds.length}</span>
          </p>
          <p className="mt-2 max-w-[30rem] text-[1.1rem]">
            {letIn === 0
              ? "Nothing hostile got past you."
              : `${letIn} attack${letIn > 1 ? "s" : ""} got past you. Each one would have been an account takeover.`}{" "}
            {refused > 0 && `You also refused ${refused} request${refused > 1 ? "s" : ""} that ${refused > 1 ? "were" : "was"} fine.`}
          </p>
          <div className="mt-8 flex flex-wrap gap-4">
            <button
              className="btn"
              onClick={() => {
                setAnswers([]);
                setI(0);
              }}
            >
              Run it again
            </button>
            <Link href="/install" className="btn btn-ghost no-underline">
              Put Bouncer on your door →
            </Link>
          </div>
        </div>
        <ol className="panel divide-y divide-line">
          {rounds.map((r, k) => {
            const ok = isCorrect(r, answers[k]);
            return (
              <li key={r.id} className="flex items-center gap-4 px-5 py-3">
                <span
                  className="mono w-[4.2rem] flex-none text-[0.68rem] font-semibold uppercase tracking-[0.12em]"
                  style={{ color: ok ? "var(--ok)" : "var(--deny)" }}
                >
                  {ok ? "Right" : "Missed"}
                </span>
                <span className="flex-1 text-[0.93rem]">{r.title}</span>
                <span className="mono text-[0.68rem] uppercase tracking-[0.1em] text-fog">
                  you: {answers[k]} · {r.expect === "caution" ? "either" : r.expect}
                </span>
              </li>
            );
          })}
        </ol>
      </div>
    );
  }

  const correct = revealed && isCorrect(s, answer);

  return (
    <div className="mt-8">
      {/* Progress */}
      <div className="mb-8 flex items-center gap-1.5" aria-label={`Round ${i + 1} of ${rounds.length}`}>
        {rounds.map((r, k) => (
          <span
            key={r.id}
            className="h-1.5 flex-1"
            style={{
              background:
                k < answers.length
                  ? isCorrect(r, answers[k])
                    ? "var(--ok)"
                    : "var(--deny)"
                  : k === i
                    ? "var(--hi)"
                    : "var(--line)",
            }}
          />
        ))}
        <span className="mono ml-3 text-[0.72rem] tabular-nums text-fog">
          {String(i + 1).padStart(2, "0")}/{rounds.length}
        </span>
      </div>

      <div className="grid gap-10 lg:grid-cols-[0.95fr_1.05fr]">
        {/* The situation */}
        <div>
          <p className="kicker text-hi">What just happened</p>
          <p className="mt-2 text-[1.15rem] leading-snug">{s.story}</p>
          <div className="mt-6">
            <ConsentMock report={report} appName={s.appName} code={CODE.exec(s.story)?.[1]} />
          </div>
          <div className="mt-6 grid grid-cols-2 gap-4">
            <button className="btn btn-deny justify-center" onClick={() => choose("deny")} disabled={revealed}>
              Deny
            </button>
            <button className="btn justify-center" onClick={() => choose("allow")} disabled={revealed}>
              Allow
            </button>
          </div>
        </div>

        {/* The reveal */}
        <div>
          {!revealed ? (
            <div className="panel flex h-full min-h-[22rem] flex-col items-center justify-center gap-3 p-8 text-center">
              <p className="display text-[3.2rem] text-line">Your call</p>
              <p className="max-w-[22rem] text-fog">
                You have the same information a real consent screen gives you. Decide, then see what Bouncer would have
                told you.
              </p>
            </div>
          ) : (
            <div className="reveal space-y-6">
              <div className="panel p-6" style={{ borderColor: correct ? "var(--ok)" : "var(--deny)" }}>
                <p className="display text-[2.6rem]" style={{ color: correct ? "var(--ok)" : "var(--deny)" }}>
                  {s.expect === "caution" ? "Defensible either way" : correct ? "Right call" : "That was the trap"}
                </p>
                <p className="mt-2 text-[1.05rem]">{s.lesson}</p>
                <p className="kicker mt-4">Based on</p>
                <p className="mt-1 text-[0.88rem] text-bone/75">{s.basis}</p>
              </div>
              <ReportSlip report={report} compact />
              <button className="btn" onClick={() => setI((n) => n + 1)}>
                {i + 1 === rounds.length ? "See your result →" : "Next round →"}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
