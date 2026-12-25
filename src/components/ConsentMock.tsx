import type { Report } from "@/core";

/**
 * A plain replica of what a consent or device-code screen tells you. It is
 * deliberately generic (no logos, no brand styling, permanently labelled as a
 * replica) because the point is the wording and the address bar, not the look.
 */
export function ConsentMock({
  report,
  appName,
  code,
  onAllow,
  onCancel,
}: {
  report: Report;
  appName?: string;
  /** Device code shown in the story, if any. */
  code?: string;
  onAllow?: () => void;
  onCancel?: () => void;
}) {
  const req = report.request;
  const endpoint = req.endpoint.replace(/^https?:\/\//, "");
  const slash = endpoint.indexOf("/");
  const host = slash === -1 ? endpoint : endpoint.slice(0, slash);
  const path = slash === -1 ? "" : endpoint.slice(slash);
  const name = appName || "An app";
  const interactive = Boolean(onAllow || onCancel);

  return (
    <div className="consent" data-bouncer-consent>
      <div className="demo-banner">Replica for training · not a real sign-in page</div>
      <div className="addressbar" title="This is the address you would really see">
        <span aria-hidden>🔒</span>
        <span className="truncate">
          <b>{host}</b>
          {path}
          {req.flow !== "device" && "?client_id=…"}
        </span>
      </div>

      <div className="px-7 pb-7 pt-6">
        <p className="text-[0.8rem] font-medium text-[#5f6673]">Sign in with {req.providerName}</p>

        {req.flow === "device" ? (
          <>
            <h3 className="mt-3 text-[1.35rem] font-semibold leading-tight">Enter code</h3>
            <p className="mt-2 text-[0.92rem] text-[#444b57]">
              Enter the code displayed on your app or device.
            </p>
            <div className="mono mt-4 rounded-lg border border-[#c8cdd6] px-4 py-3 text-[1.05rem] tracking-[0.2em] text-[#1d1d1f]">
              {code ?? "XXXX-XXXX"}
            </div>
          </>
        ) : (
          <>
            <h3 className="mt-3 text-[1.35rem] font-semibold leading-tight">
              <span data-bouncer-app>{name}</span> wants{" "}
              {req.flow === "admin-consent" ? "access for your whole organisation" : `access to your ${req.providerName} Account`}
            </h3>
            <p className="mt-4 text-[0.82rem] font-medium text-[#5f6673]">This will allow {name} to:</p>
            <ul className="mt-2 divide-y divide-[#e6e9ee] border-y border-[#e6e9ee]">
              {report.scopes.map((s) => (
                <li key={s.scope} className="flex items-start gap-3 py-2.5 text-[0.92rem]">
                  <span className="mt-[0.45rem] h-1.5 w-1.5 flex-none rounded-full bg-[#1a56db]" />
                  {s.title}
                </li>
              ))}
            </ul>
            <p className="mt-4 text-[0.78rem] text-[#6b7280]">
              Make sure you trust {name}. You may be sharing sensitive information with this site or app.
            </p>
          </>
        )}

        <div className="mt-6 flex justify-end gap-3">
          <button className="consent-btn" onClick={onCancel} disabled={!interactive} type="button">
            Cancel
          </button>
          <button className="consent-btn" data-primary="true" onClick={onAllow} disabled={!interactive} type="button">
            {req.flow === "device" ? "Next" : "Allow"}
          </button>
        </div>
      </div>
    </div>
  );
}
