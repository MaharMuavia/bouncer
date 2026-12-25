// Captures the website screenshots used in the README (the dev server must be running).
//   node scripts/screenshots.mjs
import { mkdirSync } from "node:fs";
import { chromium } from "playwright-core";

const BASE = process.env.BOUNCER_SITE || "http://localhost:3000";
const OUT = "docs/screenshots";
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || undefined });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
const shot = async (name, opts = {}) => {
  await page.waitForTimeout(900);
  await page.screenshot({ path: `${OUT}/${name}.png`, ...opts });
  console.log("saved", name);
};

await page.goto(`${BASE}/`, { waitUntil: "networkidle" });
await shot("site-home");

await page.goto(`${BASE}/playground?s=ms-security-update-bec`, { waitUntil: "networkidle" });
await shot("site-playground");

await page.goto(`${BASE}/playground?s=inbox-ai-agent`, { waitUntil: "networkidle" });
await page.getByText("AI-agent check").scrollIntoViewIfNeeded();
await shot("site-agent-check");

await page.goto(`${BASE}/train`, { waitUntil: "networkidle" });
await page.getByRole("button", { name: "Allow", exact: true }).last().click();
await page.getByRole("button", { name: /next round/i }).click();
await page.getByRole("button", { name: "Allow", exact: true }).last().click();
await page.evaluate(() => window.scrollTo(0, 0));
await shot("site-train");

await browser.close();
