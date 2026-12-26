# Devpost submission kit

Everything to paste into the ForgeHacks December 2026 submission form, plus a script for the demo video. Replace the one remaining placeholder marked `<<…>>` once the video is uploaded.

- **Deadline:** Sunday 27 December 2026, 12:00 PM ET
- **Track:** AI + Cybersecurity
- **Required:** title, short description, track, public demo video (3 minutes or less), public GitHub repository with README, written description

---

## Project title

Bouncer: the guard for the Allow button

## Short description (tagline)

Consent phishing happens on the real Google and Microsoft login pages, so filters, passwords and MFA stay silent. Bouncer checks every app at the door and tells you what it could really do before you click Allow.

## Links

- Repository: https://github.com/MaharMuavia/bouncer
- Live site: https://bouncer-guard.vercel.app
- Video: `<<YouTube URL>>`

---

## Written description

### Problem and who it is for

The newest account takeovers do not use a fake login page. In **consent phishing**, a link sends you to the genuine Google or Microsoft sign-in. You enter your real password and your real MFA code, and then one screen asks whether an app may use your account. One click on Allow gives the attacker's app your mailbox. In **device-code phishing**, a message gives you a short code to type into a genuine Microsoft page, and typing it signs the attacker's computer in as you.

The FBI issued public alerts on both in 2026 (IC3 PSA260901 on consent phishing, PSA260521 on the Kali365 device-code kit). The consent-phishing alert states that it bypasses "both passwords and multi-factor authentication" and that access "can only be revoked by the victim invalidating the token in their application security settings; not by changing the password."

Every existing defence looks for something fake: a bad address, a stolen password. Here nothing is fake, so nothing fires. The only place left to stop the attack is the consent screen itself, and that screen is vague, takes ten seconds to click through, and shows an app name the attacker typed.

Bouncer is for anyone who signs in with Google, Microsoft, GitHub, Discord or Slack. That includes students connecting new AI tools to their accounts every week, and it includes AI agents, which now click Allow on people's behalf.

### What it does

Bouncer runs five checks on the consent screen:

1. **ID check.** It shows where the access is really delivered. The app's name is typed by its author; the return address is registered with the provider and cannot be faked.
2. **Dress code.** An on-device model works out what kind of app this claims to be and compares the request with what such apps need. A PDF converter asking for your inbox does not get in.
3. **The list.** It recognises Microsoft's and GitHub's own genuine tools when a website starts them for you, which is how ConsentFix and device-code attacks work.
4. **No codes from strangers.** On a device-code page it covers the page and asks whose code this is before anything can be typed.
5. **Agent check.** It flags a single grant that hands an AI agent private data, content strangers control, and a way to send data out.

It then shows the blast radius: the concrete steps an attacker would take in the first hour.

It ships as a browser extension for people, an MCP tool for AI agents, and a website with a link checker and a twelve-round training game built from documented attacks.

### Technical approach and how AI is used

One engine in pure TypeScript powers all three surfaces. It parses the OAuth request, looks up each permission in a knowledge base of 254 permissions across five providers, maps permissions to capabilities, and scores combinations, identity signals and flow type.

AI is used in three places, and deliberately not in others.

- **On-device purpose model.** A sentence-embedding model (all-MiniLM-L6-v2, about 23 MB) runs in a Web Worker in the browser. It embeds what the app says about itself and matches it against 17 app-category prototypes, so the engine can ask whether an app of this kind needs each permission. The text never leaves the device, and below a similarity threshold the model answers "unknown" instead of guessing.
- **AI investigator.** An opt-in deep check. It first gathers evidence with no model involved: domain registration date, whether a real website answers, what it claims to be, whether it publishes a privacy policy. A language model (the open-weights gpt-oss-120b by default) then judges, permission by permission, whether the stated purpose justifies the request, and returns a structured verdict. The app's own website is treated as hostile input: its text is fenced off and the model is told never to obey instructions inside it. A test plants such an instruction to verify this.
- **Agent check.** A capability model that detects when one grant completes the "lethal trifecta" for an AI agent.

The parts that must never be wrong stay deterministic. Permissions are read only from the request parameters, never from page text. Unknown permissions are reported as unknown. If Bouncer cannot see the permission list, it says so.

### Results

- 72 of 72 unit tests pass.
- The extension passes 19 checks in a real Chromium, including on the live Google, Microsoft and GitHub sign-in pages.
- Against a live model, the investigator judged 3 of 3 test cases correctly, including a website whose description tells the AI reviewer to answer "allow". It refused and listed that as a red flag.
- Reality check on real requests. I ran Bouncer on about 1,000 distinct real permission requests from urlscan.io's public index. In a hold-out sample of 364 that I had not looked at, it recognised 99% of the permissions used, let 96% of requests through without interruption, and never interrupted a plain sign-in (0 of 146). The first run was worse: 8 of its 12 high-risk verdicts were wrong, for example it called Microsoft's own outlook.cloud.microsoft an imitation. Those mistakes are fixed and documented in the README. These requests have no labels, so this measures noise and coverage, not detection.
- With the on-device model deciding app categories (run it at `/bench`), verdicts match on 40 of 40 labelled requests, with no attack let through.
- On those 40 requests, modelled on documented campaigns, the full engine matches every label. A baseline that warns on any high-severity permission raises a false alarm on 44% of legitimate apps and misses device-code attacks entirely. I wrote both the scenarios and the engine, so this shows the design works as intended and that each layer contributes. It is not an independent detection rate.

### Real-world impact

Consent phishing is the attack that passkeys and MFA do not stop, and the usual advice ("check the address") is wrong for it, because the address is genuine. Bouncer puts the missing information on the screen at the moment of decision, in plain language, with no account and no data leaving the device. The training game teaches the same judgement in two minutes. The agent tool closes the same gap for AI agents acting on someone's behalf.

### What was built during the hackathon

All of it. No earlier project was extended. Claude Code was used as a coding assistant.

### Prior work

The closest existing project is OAuth Consent Diff, a rule-based extension that compares a request with a saved baseline. Bouncer adds purpose matching with an on-device model, an AI investigator, a device-code gate, ConsentFix detection, a blast-radius view, the agent check, and a tool for AI agents.

### What is next

A labelled corpus of real consent requests to train the purpose model on, the embedding model inside the extension, and a larger list of known clients.

---

## Demo video script (about 2 minutes 50 seconds)

Record at 1080p. Keep the browser zoom at 100%. Have three tabs ready: the site home page, `/install`, and `/train`. Load the extension first (download it from the site's Install page, unzip, then "Load unpacked" in chrome://extensions).

| Time | On screen | Say |
|---|---|---|
| 0:00 | Home page hero | "This is a phishing attack with no fake website. The login page is real. Your password is never stolen. Your MFA works. And the attacker still gets your account." |
| 0:15 | Scroll to the comparison table | "It's called consent phishing. You sign in to the real Google or Microsoft, and then one screen asks: allow this app? The FBI warned about it twice this year. Changing your password afterwards does not help." |
| 0:32 | `/install`, click **A free PDF converter** | "Here is what that looks like. I searched for a PDF converter, and it asked me to sign in with Google." |
| 0:40 | Demo consent screen with the Bouncer panel | "This is Bouncer. It reads the request and gives it an F. The app calls itself QuickPDF, but anyone can type a name. Access is delivered to a free web page anyone can create. And it wants to read all my email. Why would a document tool need that?" |
| 1:02 | Scroll the panel to the first-hour steps | "It shows me what happens next: reset my bank password, read the reset link in my inbox, sign in." |
| 1:12 | `/install`, click **Join the meeting with this code** | "The second attack. Someone sends me a code and says: enter it on Microsoft's page to join the meeting." |
| 1:20 | Device-code gate | "The page is genuine. Bouncer stops me before I can type and asks one question: whose code is this? If someone gave it to me, their computer is about to be signed in as me." |
| 1:35 | Click **Someone gave it to me** | "Do not enter it." |
| 1:40 | `/playground`, load **An AI agent for your inbox** | "The same engine runs on the website. This one is an AI agent that wants to read and send my mail. For an agent, that's plausible, and that's the problem." |
| 1:52 | Scroll to the AI-agent check | "One grant gives it private data, content that strangers control, and a way to send data out. Anyone who emails me can try to steer it." |
| 2:02 | Purpose model indicator, then **Investigate** | "Two models work here. A small one runs in my browser and works out what kind of app this claims to be. The investigator looks up how old the website is and asks a language model whether the purpose justifies each permission." |
| 2:20 | `/train`, play one round | "There is a two-minute training game built from real attacks." |
| 2:30 | Terminal: `node scripts/test-mcp.mjs` | "And because AI agents now click Allow for us, Bouncer is also a tool an agent can call first." |
| 2:40 | Home page | "Bouncer. It checks every app at the door. Open source, and it runs on your device." |

---

## Checklist before submitting

- [ ] Repository is public and the README renders with screenshots
- [ ] Site is deployed and the link works in a private window
- [ ] Extension loads from `extension/dist` and the panel appears on a demo link
- [ ] Video is public or unlisted on YouTube and under 3 minutes
- [ ] Track is set to AI + Cybersecurity
- [ ] The video placeholder above is replaced
