import type { Metadata } from "next";
import { Big_Shoulders, IBM_Plex_Mono, Schibsted_Grotesk } from "next/font/google";
import Link from "next/link";
import "./globals.css";

const display = Big_Shoulders({ variable: "--font-big-shoulders", subsets: ["latin"] });
const body = Schibsted_Grotesk({ variable: "--font-schibsted", subsets: ["latin"] });
const mono = IBM_Plex_Mono({ variable: "--font-plex-mono", subsets: ["latin"], weight: ["400", "500", "600"] });

export const metadata: Metadata = {
  title: "Bouncer — the guard for the Allow button",
  description:
    "Consent phishing happens on the real Google and Microsoft sign-in pages, so phishing filters, passwords and MFA do not stop it. Bouncer checks every app at the door.",
};

const NAV = [
  { href: "/playground", label: "Check a link" },
  { href: "/train", label: "Train" },
  { href: "/install", label: "Install" },
];

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${display.variable} ${body.variable} ${mono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col">
        <header className="relative z-10">
          <div className="mx-auto flex max-w-[1240px] items-center justify-between px-5 py-4 sm:px-8">
            <Link href="/" className="flex items-baseline gap-3 no-underline">
              <span className="display text-[2rem] leading-none text-hi">Bouncer</span>
              <span className="kicker hidden sm:inline">checks apps at the door</span>
            </Link>
            <nav className="flex items-center gap-1 sm:gap-2">
              {NAV.map((n) => (
                <Link
                  key={n.href}
                  href={n.href}
                  className="mono px-2.5 py-1.5 text-[0.74rem] uppercase tracking-[0.12em] text-fog no-underline transition-colors hover:text-hi"
                >
                  {n.label}
                </Link>
              ))}
            </nav>
          </div>
          <div className="tape-thin opacity-70" />
        </header>
        <main className="relative z-10 flex-1">{children}</main>
        <footer className="relative z-10 mt-24">
          <div className="tape" />
          <div className="mx-auto flex max-w-[1240px] flex-col gap-2 px-5 py-7 text-sm text-fog sm:flex-row sm:items-center sm:justify-between sm:px-8">
            <p>
              Built for ForgeHacks, December 2026 · AI + Cybersecurity. Open source, runs on your device.
            </p>
            <p className="mono text-[0.72rem] uppercase tracking-[0.12em]">
              <Link href="/bench" className="text-hi no-underline hover:underline">
                Run the benchmark
              </Link>{" "}
              · Not affiliated with Google, Microsoft, GitHub, Discord or Slack.
            </p>
          </div>
        </footer>
      </body>
    </html>
  );
}
