import type { Metadata } from "next";
import { demoPath } from "@/core/demo";
import { SCENARIOS } from "@/core/scenarios";

export const metadata: Metadata = {
  title: "Install — Bouncer",
  description: "Add the Bouncer browser extension, or give your AI agent a tool to check consent links.",
};

const REPO = "https://github.com/MaharMuavia/bouncer";

const HOSTS = [
  "accounts.google.com",
  "login.microsoftonline.com · login.live.com · microsoft.com/devicelogin",
  "github.com/login",
  "discord.com/oauth2",
  "slack.com/oauth",
];

const DEMOS = [
  "pdf-converter-gmail",
  "google-docs-worm",
  "ms-device-code-lure",
  "ms-consentfix",
  "inbox-ai-agent",
  "github-security-alert",
  "discord-nitro-giveaway",
  "zoom-calendar",
  "duolingo-signin",
];

const MCP_CONFIG = `{
  "mcpServers": {
    "bouncer": {
      "command": "npx",
      "args": ["tsx", "/path/to/bouncer/mcp/server.ts"]
    }
  }
}`;

function Step({ n, title, children }: { n: string; title: string; children: React.ReactNode }) {
  return (
    <li className="grid gap-x-6 gap-y-1 border-b border-line py-6 sm:grid-cols-[4rem_1fr]">
      <span className="display text-[2.4rem] text-hi">{n}</span>
      <div>
        <h3 className="display text-[1.7rem]">{title}</h3>
        <div className="mt-2 max-w-[42rem] space-y-2 text-bone/80">{children}</div>
      </div>
    </li>
  );
}

export default function InstallPage() {
  const demos = DEMOS.map((id) => SCENARIOS.find((s) => s.id === id)!).filter(Boolean);

  return (
    <div className="mx-auto max-w-[1240px] px-5 pb-10 pt-10 sm:px-8">
      <p className="kicker">Chrome, Edge, Brave, Arc · about one minute</p>
      <h1 className="display mt-3 text-[clamp(2.8rem,7vw,5.4rem)]">Put Bouncer on your door</h1>

      <div className="mt-10 grid gap-12 lg:grid-cols-[1.15fr_0.85fr]">
        <section>
          <h2 className="kicker text-hi">Browser extension</h2>
          <ol className="mt-2 border-t border-line">
            <Step n="01" title="Download and unzip">
              <p>
                <a href="/bouncer-extension.zip" download className="btn btn-sm no-underline">
                  Download the extension ↓
                </a>
              </p>
              <p>
                Unzip it. You get a folder called <code className="mono text-[0.85em]">bouncer-extension</code>. Prefer
                to build it yourself? The source is on{" "}
                <a href={REPO} className="text-hi">
                  GitHub
                </a>
                : <code className="mono text-[0.85em]">pnpm install &amp;&amp; pnpm build:ext</code>.
              </p>
            </Step>
            <Step n="02" title="Load it">
              <p>
                Open <code className="mono text-[0.85em]">chrome://extensions</code>, switch on{" "}
                <strong>Developer mode</strong>, choose <strong>Load unpacked</strong> and pick the{" "}
                <code className="mono text-[0.85em]">bouncer-extension</code> folder.
              </p>
            </Step>
            <Step n="03" title="Try it">
              <p>
                Open any of the demo links below. Bouncer&apos;s panel appears on the page. It does the same on the real
                sign-in pages the next time a site asks for access to one of your accounts.
              </p>
            </Step>
          </ol>
        </section>

        <aside className="space-y-6">
          <div className="panel p-6">
            <h2 className="kicker text-hi">What the extension can see</h2>
            <p className="mt-3 text-[0.95rem] text-bone/85">
              A tool that warns about over-permissioned apps should not be one. Bouncer asks the browser for access to
              these sign-in pages and nothing else:
            </p>
            <ul className="mono mt-3 space-y-1.5 text-[0.76rem] text-bone/80">
              {HOSTS.map((h) => (
                <li key={h} className="flex gap-2">
                  <span className="text-hi">→</span>
                  {h}
                </li>
              ))}
            </ul>
            <p className="mt-4 text-[0.88rem] text-fog">
              No browsing history, no other websites, no account data. The analysis runs inside the page. The optional
              Deep check sends only the destination address, the app&apos;s name and the permission list.
            </p>
          </div>
        </aside>
      </div>

      <section id="try" className="mt-20 scroll-mt-8">
        <h2 className="display text-[clamp(2.2rem,5vw,3.6rem)]">Try it on the demo provider</h2>
        <p className="mt-3 max-w-[44rem] text-bone/80">
          These open Bouncer&apos;s own stand-in for a consent screen, carrying the same request as a documented case.
          With the extension installed, its panel appears. Without it, the page offers to open the request in the link
          checker.
        </p>
        <div className="mt-6 grid gap-px bg-line sm:grid-cols-2 lg:grid-cols-3">
          {demos.map((s) => (
            // A plain link on purpose: a real sign-in always starts with a full page
            // load, and that is the moment the extension looks at.
            <a
              key={s.id}
              href={demoPath(s) ?? "/playground"}
              className="group flex flex-col bg-ink p-5 no-underline transition-colors hover:bg-ink-2"
            >
              <span className="mono flex items-center gap-2 text-[0.66rem] uppercase tracking-[0.12em] text-fog">
                <span
                  className="inline-block h-2 w-2 rounded-full"
                  style={{
                    background: s.expect === "deny" ? "var(--deny)" : s.expect === "caution" ? "var(--think)" : "var(--ok)",
                  }}
                />
                {s.expect === "deny" ? "attack" : s.expect === "caution" ? "grey area" : "legitimate"}
              </span>
              <span className="display mt-2 text-[1.5rem] leading-[0.95] group-hover:text-hi">{s.title}</span>
              <span className="mt-2 text-[0.85rem] text-fog">{s.story}</span>
            </a>
          ))}
        </div>
      </section>

      <section id="agents" className="mt-20 grid scroll-mt-8 gap-10 lg:grid-cols-[1fr_1fr]">
        <div>
          <h2 className="display text-[clamp(2.2rem,5vw,3.6rem)]">For AI agents</h2>
          <p className="mt-3 max-w-[36rem] text-bone/80">
            Browser agents meet consent screens too, and they click Allow on your behalf. Bouncer ships a small MCP
            server with one tool, <code className="mono text-[0.85em] text-hi">check_consent_request</code>. Give it to
            your agent and tell it to call the tool before approving any sign-in or permission page.
          </p>
          <p className="mt-3 max-w-[36rem] text-bone/80">
            It returns the same verdict the extension shows, as structured data: grade, where access is delivered, what
            the app could do, and whether to stop and ask you.
          </p>
        </div>
        <pre className="panel mono overflow-x-auto p-5 text-[0.78rem] leading-relaxed text-bone/90">{MCP_CONFIG}</pre>
      </section>
    </div>
  );
}
