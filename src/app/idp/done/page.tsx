import Link from "next/link";
import { Suspense } from "react";
import { DoneMessage } from "./DoneMessage";

export const metadata = { title: "Demo finished — Bouncer", robots: { index: false } };

export default function DonePage() {
  return (
    <div className="mx-auto max-w-[46rem] px-5 pb-10 pt-16 sm:px-8">
      <p className="kicker">Demo identity provider</p>
      <Suspense fallback={null}>
        <DoneMessage />
      </Suspense>
      <div className="mt-8 flex flex-wrap gap-4">
        <Link href="/install#try" className="btn no-underline">
          Try another
        </Link>
        <Link href="/train" className="btn btn-ghost no-underline">
          Take the door test
        </Link>
      </div>
    </div>
  );
}
