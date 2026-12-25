"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useSyncExternalStore } from "react";
import { ConsentMock } from "@/components/ConsentMock";
import { analyze } from "@/core";
import { demoHints } from "@/core/demo";

/** The extension marks the page when it is active here. */
function subscribe(onChange: () => void) {
  const obs = new MutationObserver(onChange);
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-bouncer-active"] });
  return () => obs.disconnect();
}
const extensionActive = () => document.documentElement.hasAttribute("data-bouncer-active");

export function DemoIdp() {
  const router = useRouter();
  const pathname = usePathname();
  const search = useSearchParams().toString();
  const extension = useSyncExternalStore(subscribe, extensionActive, () => false);

  // The engine recognises the demo provider by its path, on any host.
  const href = `https://demo.bouncer${pathname}${search ? `?${search}` : ""}`;
  const hints = demoHints(href);
  const report = analyze({ url: href, ...hints });

  if (!report) {
    return (
      <div className="panel p-8">
        <h1 className="display text-[2.4rem]">Demo identity provider</h1>
        <p className="mt-3 text-bone/75">
          This page stands in for a real consent screen. Open it from the{" "}
          <Link href="/install#try" className="text-hi">
            list of demo links
          </Link>
          .
        </p>
      </div>
    );
  }

  const finish = (result: "allowed" | "denied") => router.push(`/idp/done?result=${result}`);
  const code = /^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(new URLSearchParams(search).get("code") ?? "")
    ? new URLSearchParams(search).get("code")!
    : undefined;

  return (
    <div className="grid gap-10 lg:grid-cols-[1fr_0.8fr]">
      <div className="mx-auto w-full max-w-[30rem]">
        <ConsentMock
          report={report}
          appName={hints.appName}
          code={code}
          onAllow={() => finish("allowed")}
          onCancel={() => finish("denied")}
        />
      </div>
      <aside className="space-y-4">
        <p className="kicker text-hi">Demo identity provider</p>
        <h1 className="display text-[2.6rem]">Nothing here is real</h1>
        <p className="text-bone/80">
          This stands in for a provider&apos;s consent screen so the Bouncer extension can be shown without signing in to
          anything. The extension treats this address exactly as it treats the real Google, Microsoft, GitHub, Discord
          and Slack pages.
        </p>
        <div className="panel p-4">
          <p className="mono flex items-center gap-2 text-[0.72rem] uppercase tracking-[0.12em]">
            <span
              className="inline-block h-2 w-2 rounded-full"
              style={{ background: extension ? "var(--ok)" : "var(--think)" }}
            />
            {extension ? "Bouncer extension is active on this page" : "Bouncer extension not detected"}
          </p>
          {!extension && (
            <p className="mt-2 text-[0.88rem] text-fog">
              <Link href="/install" className="text-hi">
                Install it
              </Link>{" "}
              to see its panel appear here, or{" "}
              <Link href={`/playground?url=${encodeURIComponent(href)}`} className="text-hi">
                open this request in the link checker
              </Link>
              .
            </p>
          )}
        </div>
      </aside>
    </div>
  );
}
