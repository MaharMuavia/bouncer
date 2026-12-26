// End-to-end test of the browser extension in a real Chromium.
//
//   pnpm dev                       (in another terminal: the demo provider must be running)
//   node scripts/test-extension.mjs            demo-provider checks
//   node scripts/test-extension.mjs --live     also loads real Microsoft / GitHub / Google sign-in pages (no login)
//
// Needs playwright-core and a Chromium. Set PLAYWRIGHT_CORE to a module path and
// CHROMIUM to an executable if they are not installed in this project.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const BASE = process.env.BOUNCER_SITE || "http://localhost:3000";
const LIVE = process.argv.includes("--live");
const SHOTS = resolve(process.env.SHOTS || "test-results");
const dist = resolve("extension/dist");
mkdirSync(SHOTS, { recursive: true });

const build = (shadow, site) =>
  spawnSync(process.execPath, ["scripts/build-extension.mjs"], {
    env: { ...process.env, ...(site ? { BOUNCER_SITE: site } : {}), BOUNCER_SHADOW: shadow },
    stdio: "ignore",
  });
build("open", BASE);

const spec = process.env.PLAYWRIGHT_CORE ? pathToFileURL(resolve(process.env.PLAYWRIGHT_CORE, "index.js")).href : "playwright-core";
const { chromium } = (await import(spec)).default ?? (await import(spec));

const profile = mkdtempSync(join(tmpdir(), "bouncer-ext-"));
const ctx = await chromium.launchPersistentContext(profile, {
  headless: false,
  executablePath: process.env.CHROMIUM || undefined,
  viewport: { width: 1280, height: 860 },
  args: ["--headless=new", `--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
});

let failed = 0;
const check = (name, ok, extra = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`);
};
const page = await ctx.newPage();
// Real provider pages can be slow to answer; do not mistake a slow network for a failure.
if (LIVE) page.setDefaultNavigationTimeout(120_000);
const root = page.locator("#bouncer-extension-root");
const panel = root.locator(".panel");
const shot = async (name) => {
  await page.waitForTimeout(500); // let the entrance animation finish
  await page.screenshot({ path: join(SHOTS, `${name}.png`) });
};

async function openDemo(title) {
  await page.goto(`${BASE}/install`, { waitUntil: "domcontentloaded" });
  await page.getByRole("link", { name: new RegExp(title) }).first().click();
  await page.waitForURL(/\/idp\//);
  await page.waitForSelector("html[data-bouncer-active]", { timeout: 15000 });
}

try {
  // 1. Consent phishing on the demo provider.
  await openDemo("A free PDF converter");
  await panel.waitFor({ timeout: 10000 });
  check("panel appears on a consent page", true);
  check("verdict is block", (await panel.getAttribute("data-verdict")) === "block");
  const text = await panel.innerText();
  check("shows where access is delivered", text.includes("quickpdf-tools.web.app"));
  check("reads the app name from the page", text.includes("QuickPDF Converter"));
  check("flags the purpose mismatch", /does not fit/i.test(text));
  check("page reports the extension as active", await page.getByText("Bouncer extension is active on this page").isVisible());
  await shot("ext-consent-block");

  // 2. Minimise and restore.
  await panel.locator(".x").click();
  await root.locator(".pill").waitFor();
  check("minimises to a pill", await root.locator(".pill").isVisible());
  await root.locator(".pill").click();
  await panel.waitFor();

  // 3. A safe sign-in stays quiet.
  await openDemo("Sign in to a language app");
  await panel.waitFor();
  check("safe sign-in gets grade A", (await panel.locator(".grade").innerText()).trim() === "A");
  check("safe sign-in verdict is allow", (await panel.getAttribute("data-verdict")) === "allow");
  await shot("ext-consent-allow");

  // 4. Device-code gate.
  await openDemo("Join the meeting with this code");
  const gate = root.locator(".gate");
  await gate.waitFor();
  check("device page is gated before a code can be typed", (await gate.locator(".gate-title").innerText()).toLowerCase().includes("whose code"));
  check("gate names the site that sent the person", (await gate.innerText()).includes("teams-meeting-join.example"));
  await shot("ext-device-gate");
  await gate.getByRole("button", { name: /someone gave it to me/i }).click();
  check("stranger's code → do not enter", (await gate.locator(".gate-title").innerText()).toLowerCase().includes("do not enter"));
  await shot("ext-device-stop");
  await gate.getByRole("button", { name: /go back/i }).click();
  await gate.getByRole("button", { name: /created it myself/i }).click();
  await panel.waitFor();
  check("self-started code → panel, not a block", ["allow", "caution"].includes(await panel.getAttribute("data-verdict")));

  // 5. The extension keeps out of pages that are not permission requests.
  await page.goto(`${BASE}/idp/google/authorize`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1500);
  check("no panel when there is no request", (await root.count()) === 0);

  if (LIVE) {
    // Real provider pages, not signed in. These prove the request is captured on the
    // genuine hosts even after the provider redirects.
    await page.goto(
      "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A8400&scope=https%3A%2F%2Fmanagement.core.windows.net%2F%2F.default%20offline_access%20openid%20profile&state=x",
      { waitUntil: "domcontentloaded" },
    );
    await panel.waitFor({ timeout: 60000 });
    check("live: Microsoft sign-in page recognises Azure CLI", (await panel.innerText()).includes("Azure CLI"));
    await shot("live-microsoft-azure-cli");

    await page.goto("https://www.microsoft.com/devicelogin", { waitUntil: "domcontentloaded" });
    await root.locator(".gate").waitFor({ timeout: 60000 });
    check("live: Microsoft device-code page is gated", true, page.url().split("?")[0]);
    await shot("live-microsoft-device");

    await page.goto("https://github.com/login/oauth/authorize?client_id=178c6fc778ccc68e1d6a&scope=repo%20workflow%20delete_repo&state=x", { waitUntil: "domcontentloaded" });
    await panel.waitFor({ timeout: 60000 });
    const gh = await panel.innerText();
    check("live: GitHub login page shows the captured request", /delete your repositories/i.test(gh), page.url().split("?")[0]);
    await shot("live-github");

    await page.goto("https://github.com/login/device", { waitUntil: "domcontentloaded" });
    await root.locator(".gate").waitFor({ timeout: 60000 });
    check("live: GitHub device-code page is gated", true);

    await page.goto(
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=000000000000-bouncertest.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fquickpdf-tools.web.app%2Fcb&response_type=code&access_type=offline&state=x&scope=openid%20email%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly",
      { waitUntil: "domcontentloaded" },
    );
    await panel.waitFor({ timeout: 60000 });
    check("live: Google page shows the captured request after redirects", /read all your email/i.test(await panel.innerText()), page.url().split("?")[0]);
    await shot("live-google");
  }
} catch (e) {
  failed++;
  console.log("FAIL  unexpected error:", e.message.split("\n")[0]);
  await shot("failure").catch(() => {});
} finally {
  await ctx.close();
  rmSync(profile, { recursive: true, force: true });
  build("closed"); // leave the shippable build (closed shadow root, default site) in place
}
console.log(failed ? `\n${failed} check(s) failed` : "\nAll extension checks passed");
process.exit(failed ? 1 : 0);
