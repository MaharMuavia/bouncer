import type { Metadata } from "next";
import { Suspense } from "react";
import { Playground } from "./Playground";

export const metadata: Metadata = {
  title: "Check a link — Bouncer",
  description: "Paste any sign-in or consent link and see what the app could do before you click Allow.",
};

export default function PlaygroundPage() {
  return (
    <div className="mx-auto max-w-[1240px] px-5 pb-10 pt-10 sm:px-8">
      <p className="kicker">Nothing you paste leaves this page unless you press Deep check</p>
      <h1 className="display mt-3 text-[clamp(2.8rem,7vw,5.4rem)]">Check a link</h1>
      <Suspense fallback={<p className="mono mt-10 text-sm text-fog">Loading…</p>}>
        <Playground />
      </Suspense>
    </div>
  );
}
