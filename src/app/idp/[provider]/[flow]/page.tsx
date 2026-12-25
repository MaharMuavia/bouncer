import type { Metadata } from "next";
import { Suspense } from "react";
import { DemoIdp } from "./DemoIdp";

export const metadata: Metadata = {
  title: "Demo identity provider — Bouncer",
  robots: { index: false },
};

const PROVIDERS = ["google", "microsoft", "github", "discord", "slack"];
const FLOWS = ["authorize", "device"];

export function generateStaticParams() {
  return PROVIDERS.flatMap((provider) => FLOWS.map((flow) => ({ provider, flow })));
}

/**
 * Bouncer's own stand-in for a consent screen. The browser extension treats
 * this address exactly like the real provider pages, which makes it possible
 * to demonstrate and test the extension without signing in to anything.
 */
export default function DemoIdpPage() {
  return (
    <div className="mx-auto max-w-[1240px] px-5 pb-10 pt-10 sm:px-8">
      <Suspense fallback={<p className="mono text-sm text-fog">Loading…</p>}>
        <DemoIdp />
      </Suspense>
    </div>
  );
}
