"use client";

import { useState } from "react";
import type { Report } from "@/core";
import type { Investigation } from "@/ai/investigate";

export type { Investigation };

const NEEDED = {
  yes: { label: "needed", tone: "good" },
  maybe: { label: "maybe", tone: "warn" },
  no: { label: "not needed", tone: "bad" },
} as const;

const REC = {
  allow: { label: "AI: looks consistent", tone: "good" },
  caution: { label: "AI: unproven", tone: "warn" },
  deny: { label: "AI: do not allow", tone: "solid-bad" },
} as const;

export function InvestigatorPanel({
  report,
  purposeText,
  investigation,
  onResult,
}: {
  report: Report;
  purposeText?: string;
  investigation: Investigation | null;
  onResult: (i: Investigation) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const host = report.destination.host;
  const canRun = Boolean(host) && report.destination.kind !== "local" && report.destination.kind !== "ip";

  async function run() {
    if (!host) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/investigate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          providerName: report.request.providerName,
          host,
          appName: report.appName,
          purposeText: purposeText?.trim() || undefined,
          categoryLabel: report.category.method === "none" ? undefined : report.category.label,
          scopes: report.scopes.map((s) => ({ title: s.title, severity: s.severity })),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? "The deep check failed.");
      onResult(data as Investigation);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The deep check failed.");
    } finally {
      setBusy(false);
    }
  }

  const f = investigation?.facts;
  const ai = investigation?.ai;

  return (
    <section className="slip-section">
      <h3 className="slip-title">Deep check · AI investigator</h3>

      {!investigation && (
        <>
          <p className="text-[0.88rem] text-paper-fog">
            Looks up how old the destination website is, reads what it says it is, and asks an AI model whether that
            purpose justifies each permission. Sends only the destination address, the app&apos;s name and the
            permission list.
          </p>
          <button
            onClick={run}
            disabled={busy || !canRun}
            className="mono mt-3 border-2 border-paper-ink bg-paper-ink px-3.5 py-2 text-[0.74rem] font-semibold uppercase tracking-[0.12em] text-paper transition-opacity hover:opacity-85 disabled:opacity-40"
          >
            {busy ? "Investigating…" : canRun ? `Investigate ${host}` : "No website to investigate"}
          </button>
          {error && <p className="mt-2 text-[0.85rem]" style={{ color: "var(--deny-ink)" }}>{error}</p>}
        </>
      )}

      {f && (
        <div className="space-y-4">
          <dl className="grid gap-x-4 gap-y-1.5 text-[0.88rem] sm:grid-cols-[9.5rem_1fr]">
            <dt className="text-paper-fog">Domain registered</dt>
            <dd>
              {f.registeredOn ? (
                <>
                  <strong>{f.registeredOn}</strong>{" "}
                  <span
                    className="tag"
                    data-tone={f.domainAgeDays! < 30 ? "solid-bad" : f.domainAgeDays! < 180 ? "warn" : "good"}
                  >
                    {f.domainAgeDays! < 60
                      ? `${f.domainAgeDays} days old`
                      : f.domainAgeDays! < 730
                        ? `${Math.round(f.domainAgeDays! / 30)} months old`
                        : `${Math.floor(f.domainAgeDays! / 365)} years old`}
                  </span>
                </>
              ) : (
                <span className="text-paper-fog">{f.sharedHosting ? `not applicable (${f.sharedHosting})` : "no record found"}</span>
              )}
            </dd>
            <dt className="text-paper-fog">Website</dt>
            <dd>
              {f.reachable ? (
                <>
                  {f.title ? <strong>“{f.title}”</strong> : "reachable, no title"}
                  {f.description && <p className="text-[0.82rem] text-paper-fog">{f.description}</p>}
                </>
              ) : (
                <span className="tag" data-tone="bad">
                  nothing answered
                </span>
              )}
            </dd>
            {f.reachable && f.hasPrivacyLink !== undefined && (
              <>
                <dt className="text-paper-fog">Privacy policy</dt>
                <dd>
                  <span className="tag" data-tone={f.hasPrivacyLink ? "good" : "bad"}>
                    {f.hasPrivacyLink ? "linked" : "none found"}
                  </span>
                </dd>
              </>
            )}
            {f.notes.length > 0 && (
              <>
                <dt className="text-paper-fog">Notes</dt>
                <dd className="text-[0.84rem]">{f.notes.join(" ")}</dd>
              </>
            )}
          </dl>

          {ai ? (
            <div className="border-2 border-paper-ink p-3.5">
              <p className="mb-2 flex flex-wrap items-center gap-2">
                <span className="tag" data-tone={REC[ai.recommendation].tone}>
                  {REC[ai.recommendation].label}
                </span>
                <span className="tag">confidence {ai.confidence}</span>
                {investigation?.model && <span className="mono text-[0.62rem] text-paper-fog">{investigation.model}</span>}
              </p>
              <p className="text-[0.93rem] font-semibold leading-snug">{ai.summary}</p>
              <p className="mt-1.5 text-[0.86rem] text-paper-fog">{ai.whoIsBehind}</p>
              {ai.permissions.length > 0 && (
                <ul className="mt-3 space-y-1.5">
                  {ai.permissions.map((p, i) => (
                    <li key={i} className="text-[0.86rem]">
                      <span className="tag" data-tone={NEEDED[p.needed].tone}>
                        {NEEDED[p.needed].label}
                      </span>{" "}
                      <strong>{p.title}</strong> <span className="text-paper-fog">— {p.reason}</span>
                    </li>
                  ))}
                </ul>
              )}
              {ai.redFlags.length > 0 && (
                <ul className="mt-3 space-y-1 text-[0.86rem]">
                  {ai.redFlags.map((r, i) => (
                    <li key={i} className="flex gap-2">
                      <span style={{ color: "var(--deny-ink)" }}>▲</span>
                      {r}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <p className="text-[0.84rem] text-paper-fog">{investigation?.aiNote}</p>
          )}
        </div>
      )}
    </section>
  );
}
