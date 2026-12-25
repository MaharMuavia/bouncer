import type { Expectation, Report, Verdict } from "@/core";

const STAMP: Record<Verdict, string> = {
  allow: "OK to allow",
  caution: "Think first",
  danger: "High risk",
  block: "Don't allow",
};

const EXPECT: Record<Expectation, { label: string; tone: string }> = {
  expected: { label: "fits its purpose", tone: "good" },
  plausible: { label: "sometimes needed", tone: "" },
  unexpected: { label: "does not fit", tone: "bad" },
};

const DEST_TONE: Record<Report["destination"]["kind"], { label: string; tone: string }> = {
  "well-known": { label: "established service", tone: "good" },
  "first-party": { label: "provider's own", tone: "good" },
  "free-hosting": { label: "free page, anyone can make one", tone: "bad" },
  local: { label: "a program on a device", tone: "warn" },
  ip: { label: "bare IP address", tone: "bad" },
  insecure: { label: "not encrypted", tone: "bad" },
  unknown: { label: "no record", tone: "warn" },
  none: { label: "no return address", tone: "warn" },
};

function Pips({ sev }: { sev: number }) {
  return (
    <span className="pips" data-sev={sev} aria-label={`severity ${sev} of 4`}>
      <i />
      <i />
      <i />
      <i />
    </span>
  );
}

export interface ReportSlipProps {
  report: Report;
  /** Hide the longer sections (used in the hero and the trainer). */
  compact?: boolean;
  /** Extra section rendered before "What to do now" (the AI investigator's result). */
  children?: React.ReactNode;
}

export function ReportSlip({ report: r, compact = false, children }: ReportSlipProps) {
  const isDevice = r.request.flow === "device";
  const dest = DEST_TONE[r.destination.kind];
  const findings = r.findings.filter((f) => f.kind !== "trust" || f.points !== 0);
  const shownFindings = compact ? findings.slice(0, 3) : findings;
  const shownScopes = compact ? r.scopes.slice(0, 4) : r.scopes;

  return (
    <article className="slip" aria-label="Bouncer report">
      <div className="slip-head">
        <span>Bouncer · door slip</span>
        <span>
          {r.request.providerName} · {isDevice ? "device code" : r.request.flow === "admin-consent" ? "admin consent" : "consent"}
          {r.request.demo ? " · demo" : ""}
        </span>
      </div>

      {/* Verdict */}
      <section className="slip-section">
        <div className="flex items-start gap-4">
          <div className="grade" data-verdict={r.verdict} aria-label={`Grade ${r.grade}`}>
            {r.grade}
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="font-display text-[1.75rem] font-extrabold uppercase leading-[0.95] tracking-tight">
              {r.headline}
            </h2>
            <div className="mt-3 flex items-center gap-3">
              <div className="meter flex-1" data-verdict={r.verdict}>
                <i style={{ width: `${Math.max(3, r.score)}%` }} />
              </div>
              <span className="mono text-[0.72rem] font-semibold tabular-nums">RISK {r.score}/100</span>
            </div>
          </div>
        </div>
        <div className="-mt-1 flex justify-end pr-1">
          <span className="stamp" data-verdict={r.verdict} key={`${r.verdict}-${r.score}`}>
            {STAMP[r.verdict]}
          </span>
        </div>
      </section>

      {/* Identity */}
      {!isDevice && (
        <section className="slip-section">
          <h3 className="slip-title">Who really gets access</h3>
          <dl className="grid gap-x-4 gap-y-2.5 text-[0.9rem] sm:grid-cols-[9.5rem_1fr]">
            <dt className="text-paper-fog">Calls itself</dt>
            <dd>
              {r.appName ? (
                <>
                  <strong>“{r.appName}”</strong>{" "}
                  <span className="text-paper-fog">— a name anyone can type</span>
                </>
              ) : (
                <span className="text-paper-fog">name not provided</span>
              )}
            </dd>
            <dt className="text-paper-fog">Access is delivered to</dt>
            <dd>
              {r.destination.host ? <span className="dest">{r.destination.host}</span> : <span className="dest">—</span>}{" "}
              <span className="tag" data-tone={dest.tone}>
                {dest.label}
              </span>
              <p className="mt-1.5 text-[0.82rem] text-paper-fog">{r.destination.note}</p>
            </dd>
            <dt className="text-paper-fog">Looks like</dt>
            <dd>
              {r.category.method === "none" ? (
                <span className="text-paper-fog">unknown: tell Bouncer what the app claims to do</span>
              ) : (
                <>
                  {r.category.label}{" "}
                  <span className="tag">
                    {r.category.method === "embedding" ? "on-device model" : "keywords"} ·{" "}
                    {Math.round(r.category.confidence * 100)}%
                  </span>
                </>
              )}
            </dd>
          </dl>
        </section>
      )}

      {/* Permissions */}
      {r.scopes.length > 0 && (
        <section className="slip-section">
          <h3 className="slip-title">What it could do · {r.scopes.length} permission{r.scopes.length > 1 ? "s" : ""}</h3>
          <ul className="space-y-2.5">
            {shownScopes.map((s) => (
              <li key={s.scope} className="flex gap-3">
                <Pips sev={s.severity} />
                <div className="min-w-0">
                  <p className="text-[0.95rem] font-semibold leading-snug">
                    {s.title}{" "}
                    {r.category.method !== "none" && s.severity >= 1 && (
                      <span className="tag" data-tone={EXPECT[s.expectation].tone}>
                        {EXPECT[s.expectation].label}
                      </span>
                    )}
                  </p>
                  {!compact && (
                    <>
                      <p className="text-[0.84rem] text-paper-fog">{s.detail}</p>
                      {s.abuse && (
                        <p className="mt-0.5 text-[0.84rem]">
                          <span className="font-semibold" style={{ color: "var(--deny-ink)" }}>
                            In the wrong hands:
                          </span>{" "}
                          {s.abuse}
                        </p>
                      )}
                      <p className="mono mt-0.5 break-all text-[0.66rem] text-paper-fog">{s.scope}</p>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
          {compact && r.scopes.length > shownScopes.length && (
            <p className="mono mt-2 text-[0.7rem] text-paper-fog">+ {r.scopes.length - shownScopes.length} more</p>
          )}
        </section>
      )}

      {/* Findings */}
      {shownFindings.length > 0 && (
        <section className="slip-section">
          <h3 className="slip-title">Why Bouncer says so</h3>
          <ul className="space-y-3">
            {shownFindings.map((f) => (
              <li key={f.id} className="flex gap-3">
                <Pips sev={f.severity} />
                <div className="min-w-0 flex-1">
                  <p className="text-[0.95rem] font-semibold leading-snug">
                    {f.title}{" "}
                    {f.points !== 0 && (
                      <span className="tag" data-tone={f.points < 0 ? "good" : f.severity >= 3 ? "bad" : ""}>
                        {f.points > 0 ? "+" : ""}
                        {f.points}
                      </span>
                    )}
                  </p>
                  {!compact && <p className="text-[0.84rem] text-paper-fog">{f.detail}</p>}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Blast radius */}
      {!compact && r.blast.length > 0 && (
        <section className="slip-section">
          <h3 className="slip-title">If this goes wrong · the first hour</h3>
          {r.blast.slice(0, 6).map((p, i) => (
            <details key={p.id} open={i === 0}>
              <summary>
                <span className="flex-1 text-[0.95rem] font-semibold leading-snug">{p.title}</span>
                {p.severity >= 4 && (
                  <span className="tag" data-tone="solid-bad">
                    critical
                  </span>
                )}
              </summary>
              <ol className="steps">
                {p.steps.map((s, j) => (
                  <li key={j}>{s}</li>
                ))}
              </ol>
              <p className="mb-2 ml-[1.6rem] text-[0.82rem] text-paper-fog">
                <strong className="text-paper-ink">At stake:</strong> {p.impact}
              </p>
            </details>
          ))}
        </section>
      )}

      {/* Lethal trifecta */}
      {!compact && !isDevice && (r.trifecta.privateData.length > 0 || r.trifecta.externalSink.length > 0) && (
        <section className="slip-section">
          <h3 className="slip-title">
            AI-agent check {r.trifecta.complete ? "· all three present" : "· incomplete"}
          </h3>
          <div className="tri">
            <div data-on={r.trifecta.complete}>
              <p className="mono mb-1 text-[0.62rem] font-semibold uppercase tracking-widest text-paper-fog">
                Private data
              </p>
              {r.trifecta.privateData.length ? r.trifecta.privateData.slice(0, 3).join(" · ") : "—"}
            </div>
            <div data-on={r.trifecta.complete}>
              <p className="mono mb-1 text-[0.62rem] font-semibold uppercase tracking-widest text-paper-fog">
                Content strangers control
              </p>
              {r.trifecta.untrustedInput.length ? r.trifecta.untrustedInput.slice(0, 3).join(" · ") : "—"}
            </div>
            <div data-on={r.trifecta.complete}>
              <p className="mono mb-1 text-[0.62rem] font-semibold uppercase tracking-widest text-paper-fog">
                A way to send data out
              </p>
              {r.trifecta.externalSink.length ? r.trifecta.externalSink.slice(0, 3).join(" · ") : "—"}
            </div>
          </div>
          <p className="mt-2 text-[0.82rem] text-paper-fog">
            {r.trifecta.complete
              ? "An AI agent holding all three can be steered by a message from a stranger into leaking what it can read. This grant hands over all three at once."
              : "An AI agent becomes steerable by strangers when one grant holds all three. This one does not."}
          </p>
        </section>
      )}

      {children}

      {/* Advice */}
      <section className="slip-section">
        <h3 className="slip-title">What to do now</h3>
        <ul className="space-y-1.5 text-[0.93rem]">
          {r.advice.map((a, i) => (
            <li key={i} className="flex gap-2.5">
              <span className="mono font-semibold">→</span>
              <span>{a}</span>
            </li>
          ))}
        </ul>
      </section>
    </article>
  );
}
