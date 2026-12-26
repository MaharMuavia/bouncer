# Bouncer

**The guard for the Allow button.** Bouncer checks every app at the door: it tells you what an app could really do with your account, who actually receives the access, and whether the request looks like consent phishing or device-code phishing, in the ten seconds before you click.

**Live site: [bouncer-guard.vercel.app](https://bouncer-guard.vercel.app)** · Built for [ForgeHacks December 2026](https://forgehacks-december-2026.devpost.com/), track **AI + Cybersecurity**.

![Bouncer home page](docs/screenshots/site-home.png)

## The problem: the login page is real

The newest account takeovers do not use a fake login page.

- **Consent phishing.** A link sends you to the *genuine* Google or Microsoft sign-in. You enter your real password and your real MFA code. Then one screen asks whether an app may use your account. One click on Allow, and the attacker's app can read and send your mail. The FBI's alert of September 2026 ([PSA260901](https://www.ic3.gov/PSA/2026/PSA260901)) says this lets attackers "bypass both passwords and multi-factor authentication", and that the access "can only be revoked by the victim invalidating the token in their application security settings; not by changing the password."
- **Device-code phishing.** A message gives you a short code and tells you to enter it on a *genuine* Microsoft page. The code belongs to the attacker's computer, and typing it signs that computer in as you. The FBI's alert of May 2026 ([PSA260521](https://www.ic3.gov/PSA/2026/PSA260521)) describes a kit sold on Telegram that does exactly this.

| | Classic phishing | Consent and device-code phishing |
|---|---|---|
| The page you see | A fake copy | The real Google or Microsoft page |
| What a link filter finds | A bad address | Nothing: the address is genuine |
| Your password | Stolen | Never needed |
| MFA or a passkey | Usually stops it | You complete it yourself |
| Changing your password after | Locks them out | Changes nothing |

Every existing defence looks for something fake. Here nothing is fake. The only place left to stop the attack is the consent screen itself, and that screen is vague, quick to click through, and shows an app name that the attacker typed.

## What Bouncer does

Five checks, on the consent screen, before you decide.

1. **ID check: who really gets access?** The name on a consent screen is whatever the app's author typed. The return address is different: the provider only delivers access to an address the developer registered. Bouncer reads it and shows it. A "Google Docs" that delivers your mailbox to `docs-share.example` is not Google Docs.
2. **Dress code: does the purpose fit the permissions?** A small language model running on your device works out what kind of app this claims to be, and Bouncer compares the request with what such apps need. Full mailbox access is normal for an email client and alarming for a PDF converter.
3. **The list: is this a tool attackers borrow?** Device-code and "ConsentFix" attacks ask you to sign in to Microsoft's and GitHub's own genuine tools. Bouncer recognises them and asks the only question that matters: did you start this yourself?
4. **No codes from strangers.** On a device-code page, Bouncer covers the page and asks whose code it is before anything can be typed.
5. **Agent check.** If one grant gives an AI agent private data, content that strangers control, and a way to send data out, anyone who can email you can try to steer it. Bouncer flags that combination at consent time.

Then it shows the **blast radius**: the concrete steps an attacker would take in the first hour, such as resetting your bank password through your inbox and deleting the alert.

![The link checker on a business-email-compromise app](docs/screenshots/site-playground.png)

## Three ways to use it

| | What it is | Try it |
|---|---|---|
| **Browser extension** | Sits on the real consent and device-code pages of Google, Microsoft, GitHub, Discord and Slack | [Install](#install-the-extension) |
| **Agent tool** | An MCP server with one tool, `check_consent_request`, so a browser agent checks before it clicks Allow for you | [Connect](#give-it-to-an-ai-agent) |
| **Website** | A link checker, a twelve-round training game built from documented attacks, a demo identity provider, and a benchmark you can run in your browser | [Open it](https://bouncer-guard.vercel.app) |

The extension on Microsoft's real device-code page, and on a consent request:

| Device-code gate (live microsoft.com page behind it) | Consent panel |
|---|---|
| ![Device-code gate](docs/screenshots/live-microsoft-device.png) | ![Consent panel](docs/screenshots/ext-consent-block.png) |

## How it uses AI

Bouncer is a hybrid. The parts that must never be wrong are deterministic, and AI is used where judgement is needed.

| Layer | What it does | Where it runs |
|---|---|---|
| **Purpose model** | A sentence-embedding model (all-MiniLM-L6-v2, 8-bit, about 23 MB) turns "what the app says it does" into a vector and matches it against 17 app-category prototypes. Below a similarity threshold it answers "unknown" instead of guessing. | In your browser, in a Web Worker. The text never leaves the device. |
| **Investigator** | Opt-in due diligence. It first gathers evidence without any model: domain registration date (RDAP), whether a real website answers, what it says it is, whether it links a privacy policy. Then a language model (default: the open-weights `openai/gpt-oss-120b`) judges, permission by permission, whether the stated purpose justifies the request, and returns a structured verdict. | Server route, via Vercel AI Gateway. |
| **Agent check** | Maps every permission to capabilities and tests whether one grant completes the "lethal trifecta" for an AI agent. | On device, deterministic. |

Design decisions that matter for a security tool:

- **Permissions are read only from the request parameters, never from page text.** Page text is attacker-influenced.
- **Unknown permissions are reported as unknown.** Bouncer does not guess risk from words like "admin" inside a scope name.
- **If Bouncer cannot see the permission list, it says so** and refuses to call the request low risk.
- **The investigator treats the app's own website as hostile input.** Its text is fenced off, and the model is told never to follow instructions found inside it. A test plants an instruction in a site description to check this.
- **The investigator receives only the destination address, the app's name and the permission titles.** State values, login hints and codes are stripped before anything is stored or sent.

## Architecture

```mermaid
flowchart LR
  EXT["Browser extension"] --> P
  WEB["Website: link checker, door test, demo provider"] --> P
  MCP["MCP server: check_consent_request"] --> P

  subgraph CORE["Core engine · pure TypeScript · runs on the device"]
    P["Request parser and sanitiser"] --> K["Permission knowledge base<br/>254 permissions, 5 providers"]
    K --> R["Risk engine"]
    D["Destination check<br/>who receives the token"] --> R
    C["Known-client list"] --> R
    PU["Purpose vs power<br/>17 app categories"] --> R
    R --> B["Blast radius"]
    R --> T["Agent check"]
  end

  EM["On-device embedding model<br/>Web Worker"] --> PU

  subgraph INV["Investigator · opt-in"]
    F["Evidence: domain age,<br/>homepage, privacy policy"] --> L["Language model<br/>structured verdict"]
  end

  WEB -. "host, app name, permission titles" .-> INV
  EXT -. "host, app name, permission titles" .-> INV
  INV -. "domain age" .-> R
```

One engine, three surfaces. `src/core` has no DOM, Node or network dependencies, so the same code runs in the extension, the website, the MCP server and the benchmark.

## Results

### Tests

| Suite | Result |
|---|---|
| Unit tests (`pnpm test`) | 72 of 72 pass |
| Extension in a real Chromium, demo provider | 14 of 14 checks pass |
| Extension on live Google, Microsoft and GitHub sign-in pages (not signed in) | 5 of 5 checks pass |
| The downloadable zip, unzipped with the operating system's tool and loaded (`scripts/test-download.mjs`) | passes |
| Agent tool over the MCP protocol | 4 of 4 checks pass |
| Investigator against a live model (`scripts/try-investigator.mts`) | 3 of 3 cases correct, including a website that tells the reviewer to answer "allow" |

### Benchmark

`pnpm bench` runs the engine over 40 labelled requests: 18 legitimate, 3 grey-area and 19 attacks modelled on documented campaigns (the 2017 "Google Docs" worm, the 2024 Cyberhaven Chrome Web Store breach, the 2025 GitHub "Security Alert" campaign, device-code phishing, ConsentFix and others).

| | Exact verdict | Warns on risky | False alarms | Attacks waved through | Safe apps refused |
|---|---|---|---|---|---|
| **Bouncer, full engine** | 100% | 100% | 0% | 0 | 0 |
| Without purpose matching and context | 85% | 95% | 11% | 1 | 2 |
| Baseline: warn on any high-severity permission | 57% | 86% | 44% | 3 | 1 |

**The on-device model.** The table above uses the keyword matcher, because it runs anywhere. The website's `/bench` page runs the same 40 requests in your browser with the embedding model deciding the app category. Result: verdicts match on 40 of 40, with no attack let through and no safe app refused. The model gave a confident category for 32 requests and answered "unknown" for 8, six of which carry no description at all. It disagreed with the keyword matcher on 2 categories (it read a writing assistant as an AI assistant, and a classroom quiz tool as a game), and neither changed a verdict.

**Read these numbers for what they are.** I wrote the scenarios and their labels as well as the engine, so 100% shows that the engine behaves as designed. It is not an independent measurement of real-world detection. The useful lines are the two below it: a plain permission explainer raises a false alarm on 44% of legitimate apps and says nothing at all about device-code pages, and removing the purpose and context layers costs real accuracy.

### Reality check on real requests

The benchmark above is my own, so I also ran Bouncer on requests nobody chose for it. They come from urlscan.io's public index of scanned pages: pages that ended on a Google, Microsoft, GitHub or Discord sign-in or consent screen. Every address is sanitised before it is kept. These requests have no labels, so this measures **coverage and noise, not detection**.

I took two samples. The first I looked at and fixed things against. The second was collected afterwards, excludes everything in the first, and was run with the engine frozen.

| | First sample, as first run | First sample, after fixes | Hold-out sample, engine frozen |
|---|---|---|---|
| Distinct real requests | 654 | 640 with a visible permission list | 364 with a visible permission list |
| Permission uses recognised | 96% | 100% (1,422 of 1,428) | 99% (781 of 785) |
| Passed with no interruption | 91% | 96% | 96% |
| Plain sign-ins interrupted | 14 of 256 | 0 of 248 | 0 of 146 |
| "High risk" or "Don't allow" verdicts | 12, of which 8 were wrong | 4, all defensible | 3, of which 1 was wrong |

What the real data caught that my own scenarios never would have:

- Bouncer called `outlook.cloud.microsoft` an imitation of Microsoft. It is Microsoft's own address. Brand-owned top-level domains are now treated as first-party.
- It flagged ordinary integration subdomains such as `discord.company.com` as look-alikes. It now separates a brand name in the registered domain (built to be mistaken) from one in a free page name (ambiguous) and one in a subdomain label (normal).
- GitHub's sign-in page nests the request inside another parameter while repeating the client ID outside it. The parser missed that on 100 of 100 real pages when reading the page address alone.
- An app's own API permissions (`api://…/access_as_user`) were reported as unknown and scored as medium risk. They are now recognised for what they are.
- In the hold-out sample it refused Visual Studio Code's own GitHub sign-in. A provider's own tool that no website started now gets a "did you start this?" pause, and the refusal is kept for when a website starts it for you.

What this does **not** show:

- **Whether real attacks are caught.** There are no labels, so missed attacks cannot be counted here. Detection is supported only by the scenarios modelled on documented campaigns.
- **Google.** Google removes the permission list from the address after the first redirect, so only a handful of the scanned Google pages still carried one. The extension reads the first request instead (tested live), but that path has no large real-world sample behind it.
- **Familiarity.** Bouncer had a record of only 5 of the roughly 1,000 destinations. In the wild, almost every app is one it has never heard of, so its "established service" signal rarely applies.

Reproduce: `npx tsx scripts/realworld-collect.mts` then `npx tsx scripts/realworld-report.mts`. Results are in `bench/`.

## Install the extension

1. Download [bouncer-extension.zip](https://bouncer-guard.vercel.app/bouncer-extension.zip) and unzip it.
2. Open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked** and select the unzipped `bouncer-extension` folder.
3. Open any of the demo links on the [install page](https://bouncer-guard.vercel.app/install). The panel appears on the page.

To build it from source instead: `pnpm install && pnpm build:ext`, then load `extension/dist`.

The extension asks the browser for access to the sign-in pages of the five providers and nothing else. It has no access to your browsing history or to any other website.

## Give it to an AI agent

```bash
claude mcp add bouncer -- npx tsx /path/to/bouncer/mcp/server.ts
```

or, for any MCP client:

```json
{
  "mcpServers": {
    "bouncer": { "command": "npx", "args": ["tsx", "/path/to/bouncer/mcp/server.ts"] }
  }
}
```

The tool returns a verdict, the permission list in plain language, where access would be delivered, and `must_not_approve`. It makes no network requests.

## Run the website

```bash
pnpm install
pnpm dev          # http://localhost:3000
```

The link checker, the training game and the demo provider need no configuration. The investigator's AI verdict needs a Vercel AI Gateway key:

```bash
cp .env.example .env.local    # then set AI_GATEWAY_API_KEY
```

Without a key the investigator still shows the evidence it gathered. On Vercel, the gateway authenticates automatically and no key is needed. The default models are ones the gateway's free tier allows.

## Commands

| Command | What it does |
|---|---|
| `pnpm dev` | Website on localhost:3000 |
| `pnpm test` | Unit tests |
| `pnpm bench` | Benchmark table (`--json` writes `bench/results.json`) |
| `pnpm build:ext` | Builds the extension into `extension/dist` |
| `node scripts/test-extension.mjs` | Extension checks in Chromium (add `--live` for real provider pages) |
| `node scripts/test-mcp.mjs` | Agent tool checks |
| `npx tsx scripts/realworld-collect.mts` then `realworld-report.mts` | Reality check on real requests |
| `npx tsx scripts/try-investigator.mts` | Investigator against a live model |
| `pnpm mcp` | Starts the MCP server |

## Layout

```
src/core/        the engine: parser, permission knowledge base, risk, blast radius, scenarios
src/ai/          investigator (server) and the purpose-model hook
src/app/         website: link checker, door test, demo identity provider, API route
extension/       browser extension source and build output
mcp/             MCP server for AI agents
bench/           benchmark runner and results
tests/           unit tests
public/purpose-worker.js   the on-device embedding model worker
```

## Existing work, and what is different here

I looked for prior work before building. The closest is [OAuth Consent Diff](https://github.com/deep-sengupta/OAuth-Consent-Diff), a browser extension that compares a consent request with a saved baseline and flags new or changed permissions using rules. Enterprise products cover consent phishing for administrators. I did not find a tool that does the following, which is what Bouncer adds:

- compares what an app claims to be with what it asks for, using an on-device model;
- investigates an unknown app's website and asks a language model whether its purpose justifies each permission;
- gates device-code pages, and recognises genuine first-party tools started by a website (ConsentFix);
- shows the attacker's first hour as concrete steps;
- flags a single grant that hands an AI agent the full lethal trifecta;
- gives AI agents the same check as a tool.

## Limits

- The benchmark labels are mine, and the real-request samples have no labels. Nothing here measures how many real attacks Bouncer would catch. See the notes above.
- The first run on real requests got 8 of its 12 high-risk verdicts wrong, and the hold-out found one more mistake. Those are fixed, but rules written from knowledge rather than data will have more.
- The purpose model is zero-shot prototype matching, not a classifier trained on labelled consent requests. A labelled corpus of real consent screens would be the next step.
- In the extension, app categories come from the keyword matcher. The embedding model currently runs on the website only.
- Live tests reach the real sign-in, device-code and error pages without signing in. The final consent screen for a signed-in account, and the real Discord and Slack pages, are covered by the parser tests but have not been exercised in a browser.
- The list of known clients is small (16 entries) and hand-curated.
- Bouncer knows almost none of the apps in the wild (5 of about 1,000 destinations in the real samples). An unfamiliar app asking for large permissions gets a harsh verdict whether or not it is legitimate, until the investigator checks its website.
- On a real consent page the extension usually knows only the app's name and the site that sent you, which is often too little to judge purpose. The purpose check then stays silent, and the judgement falls to the opt-in investigator.

## Built during the hackathon

Everything in this repository was written during ForgeHacks December 2026. No earlier project was extended. Claude Code was used as a coding assistant throughout.

## License

MIT
