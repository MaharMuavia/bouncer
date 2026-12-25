import Link from "next/link";
import { ReportSlip } from "@/components/ReportSlip";
import { analyze, knownScopeCount } from "@/core";
import { SCENARIOS, scenarioById } from "@/core/scenarios";

const CHECKS = [
  {
    n: "01",
    name: "ID check",
    q: "Who really gets access?",
    body: "The name on a consent screen is whatever the app's author typed. The return address is not: the provider only delivers access to an address the developer registered. Bouncer reads that address and tells you where the keys actually go.",
  },
  {
    n: "02",
    name: "Dress code",
    q: "Does the purpose fit the permissions?",
    body: "A language model running on your device works out what kind of app this claims to be, then compares the request with what such apps need. A PDF converter asking for your inbox does not get in.",
  },
  {
    n: "03",
    name: "The list",
    q: "Is this a tool attackers borrow?",
    body: "Device-code and ConsentFix attacks use Microsoft's and GitHub's own genuine tools. Bouncer recognises them, and the programs that keep turning up in break-ins, and asks the one question that matters: did you start this?",
  },
  {
    n: "04",
    name: "No codes from strangers",
    q: "Whose device is waiting?",
    body: "On a device-code page, Bouncer stops you before the code goes in. A code from an email, a chat or a website belongs to someone else's computer.",
  },
  {
    n: "05",
    name: "Agent check",
    q: "Could a stranger steer it?",
    body: "If one grant gives an AI agent private data, content strangers control and a way to send data out, anyone who can email you can try to instruct it. Bouncer flags that combination at consent time.",
  },
];

const COMPARE: [string, string, string][] = [
  ["The page you see", "A fake copy", "The real Google or Microsoft page"],
  ["What a link filter finds", "A bad address", "Nothing: the address is genuine"],
  ["Your password", "Stolen", "Never needed"],
  ["MFA or a passkey", "Usually stops it", "You complete it yourself"],
  ["Changing your password after", "Locks them out", "Changes nothing"],
];

export default function Home() {
  const hero = analyze(scenarioById("pdf-converter-gmail")!)!;
  const scopes = knownScopeCount();

  return (
    <>
      {/* ── Hero ─────────────────────────────────────────────────────────── */}
      <section className="mx-auto grid max-w-[1240px] gap-12 px-5 pb-10 pt-12 sm:px-8 lg:grid-cols-[1.08fr_0.92fr] lg:pt-20">
        <div>
          <p className="kicker reveal">
            Two FBI public alerts in 2026 · consent phishing · device-code phishing
          </p>
          <h1 className="display reveal reveal-2 mt-5 text-[clamp(3.6rem,10.5vw,8.6rem)]">
            The login
            <br />
            page is <span className="text-hi">real.</span>
            <br />
            The app <span className="text-deny">isn&apos;t.</span>
          </h1>
          <p className="reveal reveal-3 mt-7 max-w-[34rem] text-[1.12rem] leading-relaxed text-bone/85">
            The newest account takeovers happen on the genuine sign-in page. There is no fake site for a filter to
            catch, and your password and MFA work perfectly, for the attacker. Bouncer stands at the one place left to
            stop it: <strong className="text-hi">the Allow button.</strong>
          </p>
          <div className="reveal reveal-4 mt-9 flex flex-wrap gap-4">
            <Link href="/playground" className="btn no-underline">
              Check a link →
            </Link>
            <Link href="/train" className="btn btn-ghost no-underline">
              Take the door test
            </Link>
          </div>
          <dl className="reveal reveal-4 mt-12 grid max-w-[34rem] grid-cols-3 gap-6 border-t border-line pt-6">
            <div>
              <dt className="kicker">Permissions explained</dt>
              <dd className="display mt-1 text-[2.6rem] text-hi">{scopes}</dd>
            </div>
            <div>
              <dt className="kicker">Providers</dt>
              <dd className="display mt-1 text-[2.6rem] text-hi">5</dd>
            </div>
            <div>
              <dt className="kicker">Data sent anywhere</dt>
              <dd className="display mt-1 text-[2.6rem] text-hi">0</dd>
            </div>
          </dl>
        </div>

        <div className="reveal reveal-3 relative lg:pt-4">
          <p className="kicker mb-4">
            Example · a “free PDF converter” asks to sign in with Google
          </p>
          <div className="lg:rotate-[1.2deg]">
            <ReportSlip report={hero} compact />
          </div>
        </div>
      </section>

      {/* ── Why filters cannot help ──────────────────────────────────────── */}
      <section className="mx-auto mt-16 max-w-[1240px] px-5 sm:px-8">
        <div className="grid gap-10 lg:grid-cols-[0.8fr_1.2fr]">
          <div>
            <p className="kicker">Why your other defences stay silent</p>
            <h2 className="display mt-3 text-[clamp(2.4rem,5vw,4rem)]">
              Nothing is fake,
              <br />
              so nothing fires.
            </h2>
            <p className="mt-5 max-w-[28rem] text-bone/80">
              You sign in to the real provider with your real password and your real second factor. Then one screen asks
              whether an app may use your account, and one click hands it over. A password reset afterwards does not
              take it back.
            </p>
          </div>
          <div className="panel overflow-hidden">
            <table className="w-full border-collapse text-left text-[0.92rem]">
              <thead>
                <tr className="mono text-[0.66rem] uppercase tracking-[0.14em] text-fog">
                  <th className="px-4 py-3 font-medium" />
                  <th className="px-4 py-3 font-medium">Classic phishing</th>
                  <th className="bg-hi/10 px-4 py-3 font-medium text-hi">Consent &amp; device-code phishing</th>
                </tr>
              </thead>
              <tbody>
                {COMPARE.map(([k, a, b]) => (
                  <tr key={k} className="border-t border-line">
                    <th className="px-4 py-3 font-medium text-fog">{k}</th>
                    <td className="px-4 py-3">{a}</td>
                    <td className="bg-hi/[0.06] px-4 py-3 font-semibold">{b}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* ── Door policy ──────────────────────────────────────────────────── */}
      <section className="mx-auto mt-28 max-w-[1240px] px-5 sm:px-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <h2 className="display text-[clamp(2.8rem,6vw,5rem)]">Door policy</h2>
          <p className="kicker pb-2">Five checks, in the ten seconds before you click</p>
        </div>
        <ol className="mt-8 border-t border-line">
          {CHECKS.map((c) => (
            <li
              key={c.n}
              className="group grid gap-x-8 gap-y-2 border-b border-line py-7 transition-colors hover:bg-ink-2 sm:grid-cols-[5rem_15rem_1fr] sm:px-3"
            >
              <span className="display text-[2.6rem] text-line transition-colors group-hover:text-hi">{c.n}</span>
              <div>
                <h3 className="display text-[2rem]">{c.name}</h3>
                <p className="mono mt-1 text-[0.74rem] uppercase tracking-[0.1em] text-hi">{c.q}</p>
              </div>
              <p className="max-w-[40rem] text-bone/80">{c.body}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* ── Where it works ───────────────────────────────────────────────── */}
      <section className="mx-auto mt-28 max-w-[1240px] px-5 sm:px-8">
        <p className="kicker">One engine, three doors</p>
        <div className="mt-5 grid gap-px bg-line lg:grid-cols-3">
          {[
            {
              t: "For you",
              h: "Browser extension",
              b: "Sits on the real consent and device-code pages of Google, Microsoft, GitHub, Discord and Slack. It asks for no access to any other website.",
              href: "/install",
              cta: "Install",
            },
            {
              t: "For your AI agent",
              h: "Agent tool",
              b: "Browser agents click Allow too. A small MCP server gives any agent a tool to check a consent link before it approves anything on your behalf.",
              href: "/install#agents",
              cta: "Connect",
            },
            {
              t: "For learning",
              h: "Door test",
              b: `${SCENARIOS.filter((s) => s.train).length} rounds built from documented attacks. Decide Allow or Deny, then see what the request really was.`,
              href: "/train",
              cta: "Start",
            },
          ].map((x) => (
            <div key={x.h} className="flex flex-col bg-ink p-7">
              <p className="kicker text-hi">{x.t}</p>
              <h3 className="display mt-3 text-[2.4rem]">{x.h}</h3>
              <p className="mt-3 flex-1 text-bone/80">{x.b}</p>
              <Link href={x.href} className="btn btn-ghost btn-sm mt-6 self-start no-underline">
                {x.cta} →
              </Link>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
