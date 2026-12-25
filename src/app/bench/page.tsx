import type { Metadata } from "next";
import { BenchRunner } from "./BenchRunner";

export const metadata: Metadata = {
  title: "Benchmark — Bouncer",
  description: "Run Bouncer's labelled scenarios in your own browser, with and without the on-device purpose model.",
};

export default function BenchPage() {
  return (
    <div className="mx-auto max-w-[1240px] px-5 pb-10 pt-10 sm:px-8">
      <p className="kicker">Runs in this tab · nothing is sent anywhere</p>
      <h1 className="display mt-3 text-[clamp(2.8rem,7vw,5.4rem)]">Benchmark</h1>
      <p className="mt-4 max-w-[46rem] text-bone/80">
        Forty labelled requests: legitimate apps, grey areas, and attacks modelled on documented campaigns. Each is
        judged twice, once with the keyword matcher and once with the embedding model running on this device. The
        labels were written by the same author as the engine, so read this as a regression suite, not as an independent
        detection rate.
      </p>
      <BenchRunner />
    </div>
  );
}
