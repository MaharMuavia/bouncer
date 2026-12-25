"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { ReportSlip } from "@/components/ReportSlip";
import { InvestigatorPanel, type Investigation } from "@/components/InvestigatorPanel";
import { usePurposeModel } from "@/ai/usePurposeModel";
import { analyze, type AppCategory } from "@/core";
import { demoHints } from "@/core/demo";
import { SCENARIOS, type Scenario } from "@/core/scenarios";

const GROUPS: { label: string; filter: (s: Scenario) => boolean }[] = [
  { label: "Attacks", filter: (s) => s.expect === "deny" },
  { label: "Grey areas", filter: (s) => s.expect === "caution" },
  { label: "Legitimate", filter: (s) => s.expect === "allow" },
];

export function Playground() {
  const params = useSearchParams();
  // A link handed over by the extension or the demo provider carries the request in
  // `url` and optional `app`, `purpose` and `from` hints.
  const handed = params.get("url");
  const hints = handed ? demoHints(handed) : {};
  const first = SCENARIOS.find((s) => s.id === (params.get("s") ?? "pdf-converter-gmail")) ?? SCENARIOS[0];
  const start = handed
    ? {
        url: handed,
        appName: params.get("app") ?? hints.appName,
        purposeText: params.get("purpose") ?? hints.purposeText,
        initiatorHost: params.get("from") ?? hints.initiatorHost,
      }
    : first;

  const [activeId, setActiveId] = useState<string | null>(handed ? null : first.id);
  const [url, setUrl] = useState(start.url);
  const [appName, setAppName] = useState(start.appName ?? "");
  const [purposeText, setPurposeText] = useState(start.purposeText ?? "");
  const [initiatorHost, setInitiatorHost] = useState(start.initiatorHost ?? "");
  const [selfInitiated, setSelfInitiated] = useState(handed ? false : Boolean(first.selfInitiated));
  const [evidence, setEvidence] = useState<Scenario["evidence"]>(handed ? undefined : first.evidence);
  const [investigation, setInvestigation] = useState<Investigation | null>(null);

  const model = usePurposeModel();
  // The model's answer is stored together with the text it was computed for, so a
  // stale answer is never applied to text the person has since changed.
  const [modelAnswer, setModelAnswer] = useState<{ key: string; category: AppCategory | null } | null>(null);
  const purposeKey = [appName, purposeText].filter(Boolean).join(". ").trim();
  const category = modelAnswer?.key === purposeKey ? (modelAnswer.category ?? undefined) : undefined;

  useEffect(() => {
    if (!purposeKey || model.status !== "ready") return;
    let cancelled = false;
    model.classify(purposeKey).then((c) => {
      if (!cancelled) setModelAnswer({ key: purposeKey, category: c });
    });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [purposeKey, model.status]);

  const report = useMemo(
    () =>
      analyze({
        url,
        appName,
        purposeText,
        initiatorHost: initiatorHost.trim() || undefined,
        selfInitiated,
        evidence: investigation?.evidence ?? evidence,
        category,
      }),
    [url, appName, purposeText, initiatorHost, selfInitiated, evidence, investigation, category],
  );

  function load(s: Scenario) {
    setActiveId(s.id);
    setUrl(s.url);
    setAppName(s.appName ?? "");
    setPurposeText(s.purposeText ?? "");
    setInitiatorHost(s.initiatorHost ?? "");
    setSelfInitiated(Boolean(s.selfInitiated));
    setEvidence(s.evidence);
    setInvestigation(null);
  }

  function edited<T>(setter: (v: T) => void) {
    return (v: T) => {
      setter(v);
      setActiveId(null);
      setEvidence(undefined);
      setInvestigation(null);
    };
  }

  const active = activeId ? SCENARIOS.find((s) => s.id === activeId) : undefined;
  const isDevice = report?.request.flow === "device";

  return (
    <div className="mt-8 grid gap-10 lg:grid-cols-[0.92fr_1.08fr]">
      {/* ── Input side ───────────────────────────────────────────────────── */}
      <div className="space-y-7">
        <div>
          <label className="label" htmlFor="url">
            The address of the sign-in or permission page
          </label>
          <textarea
            id="url"
            className="field min-h-[7.5rem] resize-y break-all"
            spellCheck={false}
            value={url}
            onChange={(e) => edited(setUrl)(e.target.value)}
            placeholder="https://accounts.google.com/o/oauth2/v2/auth?client_id=…&scope=…"
          />
          <p className="mt-1.5 text-[0.8rem] text-fog">
            Copy it from the address bar when a site sends you to Google, Microsoft, GitHub, Discord or Slack.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="label" htmlFor="app">
              Name shown on the screen
            </label>
            <input
              id="app"
              className="field"
              value={appName}
              onChange={(e) => edited(setAppName)(e.target.value)}
              placeholder="e.g. QuickPDF Converter"
            />
          </div>
          <div>
            <label className="label" htmlFor="from">
              Website that sent you there
            </label>
            <input
              id="from"
              className="field"
              value={initiatorHost}
              onChange={(e) => edited(setInitiatorHost)(e.target.value)}
              placeholder="e.g. quickpdf-tools.web.app"
            />
          </div>
        </div>

        <div>
          <label className="label" htmlFor="purpose">
            What the app says it does
          </label>
          <input
            id="purpose"
            className="field"
            value={purposeText}
            onChange={(e) => edited(setPurposeText)(e.target.value)}
            placeholder="e.g. Convert PDF to Word free"
          />
          <p className="mono mt-1.5 flex items-center gap-2 text-[0.68rem] uppercase tracking-[0.1em] text-fog">
            <span
              className="inline-block h-2 w-2 rounded-full"
              style={{
                background:
                  model.status === "ready" ? "var(--ok)" : model.status === "error" ? "var(--deny)" : "var(--think)",
              }}
            />
            {model.status === "ready" && "Purpose model running on this device"}
            {model.status === "loading" && `Loading on-device model… ${model.progress}%`}
            {model.status === "idle" && "On-device model not loaded yet · using keywords"}
            {model.status === "error" && "On-device model unavailable · using keywords"}
          </p>
        </div>

        {isDevice && (
          <label className="panel flex cursor-pointer items-start gap-3 p-4">
            <input
              type="checkbox"
              className="mt-1 h-4 w-4 accent-[var(--hi)]"
              checked={selfInitiated}
              onChange={(e) => edited(setSelfInitiated)(e.target.checked)}
            />
            <span className="text-[0.92rem]">
              <strong>I created this code myself</strong>, seconds ago, on a device that is in front of me.
            </span>
          </label>
        )}

        <div className="space-y-4 border-t border-line pt-6">
          <p className="kicker">Or load a documented case</p>
          {GROUPS.map((g) => (
            <div key={g.label}>
              <p className="mono mb-2 text-[0.68rem] uppercase tracking-[0.12em] text-fog">{g.label}</p>
              <div className="flex flex-wrap gap-1.5">
                {SCENARIOS.filter(g.filter).map((s) => (
                  <button key={s.id} className="chip" data-active={activeId === s.id} onClick={() => load(s)}>
                    <span className="dot" data-expect={s.expect} />
                    {s.title}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>

        {active && (
          <div className="panel p-5">
            <p className="kicker text-hi">The story</p>
            <p className="mt-2 text-[0.95rem]">{active.story}</p>
            <p className="kicker mt-4">Based on</p>
            <p className="mt-1 text-[0.88rem] text-bone/75">{active.basis}</p>
          </div>
        )}
      </div>

      {/* ── Result side ──────────────────────────────────────────────────── */}
      <div className="lg:sticky lg:top-6 lg:self-start">
        {report ? (
          <ReportSlip report={report}>
            {!isDevice && (
              <InvestigatorPanel
                key={url}
                report={report}
                purposeText={purposeText}
                investigation={investigation}
                onResult={setInvestigation}
              />
            )}
          </ReportSlip>
        ) : (
          <div className="panel p-8">
            <h2 className="display text-[2rem]">Not a permission request</h2>
            <p className="mt-3 text-bone/75">
              {url.trim()
                ? "Bouncer could not find an app asking for access in that address. It looks for a client ID together with a return address, or a known device-code page."
                : "Paste a link, or pick one of the documented cases."}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
