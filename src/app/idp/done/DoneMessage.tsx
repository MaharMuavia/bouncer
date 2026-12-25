"use client";

import { useSearchParams } from "next/navigation";

export function DoneMessage() {
  const allowed = useSearchParams().get("result") === "allowed";
  return (
    <>
      <h1 className="display mt-3 text-[clamp(2.8rem,8vw,5rem)]" style={{ color: allowed ? "var(--deny)" : "var(--ok)" }}>
        {allowed ? "You clicked Allow" : "You said no"}
      </h1>
      <p className="mt-4 text-[1.1rem] text-bone/85">
        {allowed
          ? "On a real provider, the app would now hold a token for everything on that list. Nothing was granted here: this was the demo."
          : "On a real provider, nothing would have been shared, and the app would simply have been told that you declined. Saying no is always safe."}
      </p>
    </>
  );
}
