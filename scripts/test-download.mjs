// Smoke test of the thing people actually download: unzips public/bouncer-extension.zip
// the way a person would, loads that folder into Chromium and checks the extension
// activates on a consent page. (The shipped build keeps its panel in a closed shadow
// root, so this checks activation; scripts/test-extension.mjs checks the panel itself.)
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright-core";

const BASE = process.env.BOUNCER_SITE || "http://localhost:3000";
const work = mkdtempSync(join(tmpdir(), "bouncer-zip-"));
// Unzip with the operating system's own tool, as a person would.
if (process.platform === "win32") {
  execFileSync("powershell", ["-NoProfile", "-Command", `Expand-Archive -LiteralPath 'public/bouncer-extension.zip' -DestinationPath '${work}' -Force`]);
} else {
  execFileSync("unzip", ["-q", "public/bouncer-extension.zip", "-d", work]);
}
const dir = join(work, "bouncer-extension");
if (!existsSync(join(dir, "manifest.json"))) throw new Error("zip did not unpack to bouncer-extension/manifest.json");

const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  headless: false,
  executablePath: process.env.CHROMIUM || undefined,
  args: ["--headless=new", `--disable-extensions-except=${dir}`, `--load-extension=${dir}`],
});
let ok = false;
try {
  const page = await ctx.newPage();
  await page.goto(`${BASE}/install`, { waitUntil: "domcontentloaded" });
  await page.getByRole("link", { name: /A free PDF converter/ }).first().click();
  await page.waitForURL(/\/idp\//);
  await page.waitForSelector("html[data-bouncer-active]", { timeout: 20000 });
  ok = await page.getByText("Bouncer extension is active on this page").isVisible();
} catch (e) {
  console.log("error:", e.message.split("\n")[0]);
}
await ctx.close();
rmSync(work, { recursive: true, force: true });
console.log(ok ? "PASS  the downloaded zip loads and activates on a consent page" : "FAIL  the downloaded zip did not activate");
process.exit(ok ? 0 : 1);
