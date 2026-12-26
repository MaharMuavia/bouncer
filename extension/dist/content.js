"use strict";
(() => {
  // src/core/blast.ts
  var RULES = [
    {
      id: "account-takeover-chain",
      title: "Take over your other accounts through your inbox",
      severity: 4,
      all: ["mail.read"],
      steps: (has) => [
        "Clicks \u201CForgot password\u201D on your bank, shopping and social accounts.",
        "Reads the reset links as they arrive in your inbox.",
        has("mail.modify") ? "Deletes the reset emails and security alerts so you never see them." : "Leaves the alerts unread among your other mail.",
        "Signs in to those accounts with new passwords."
      ],
      impact: "Every account that uses this email address for password resets."
    },
    {
      id: "silent-forwarding",
      title: "Hide inside your mailbox with a forwarding rule",
      severity: 4,
      all: ["mail.settings"],
      steps: () => [
        "Creates a mail rule that forwards a copy of matching messages to an outside address.",
        "Adds a second rule that moves security alerts and replies about money straight to the bin.",
        "Keeps receiving your mail even after the app is removed, until the rule itself is deleted."
      ],
      impact: "Ongoing access to your conversations, invisible in normal use."
    },
    {
      id: "impersonation",
      title: "Send messages as you to people who trust you",
      severity: 3,
      all: [],
      any: ["mail.send", "chat.send"],
      steps: (has) => [
        has("contacts.read") || has("directory.read") ? "Pulls the list of everyone you know." : "Collects addresses from your recent conversations.",
        "Sends each of them a message from your real account: a changed bank detail, an urgent favour, or this same link.",
        "Replies land in your account, so the conversation looks completely genuine."
      ],
      impact: "Friends, family and coworkers lose money or approve the same app, and it spreads from your name."
    },
    {
      id: "data-theft",
      title: "Copy your files",
      severity: 3,
      all: ["files.read"],
      steps: () => [
        "Searches your storage for words like \u201Cpassport\u201D, \u201Cpassword\u201D, \u201Ctax\u201D and \u201Cbank\u201D.",
        "Downloads everything it finds, including files other people shared with you.",
        "Uses the documents for identity fraud or sells them."
      ],
      impact: "ID scans, financial records, contracts and anything shared with you."
    },
    {
      id: "ransom",
      title: "Hold your files hostage",
      severity: 4,
      all: ["files.write"],
      steps: () => [
        "Downloads a copy of your files.",
        "Overwrites or deletes the originals, or shares them publicly.",
        "Demands payment to restore them or to keep them private."
      ],
      impact: "Loss of your documents, or public exposure of them."
    },
    {
      id: "calendar-lure",
      title: "Plant convincing invites in calendars",
      severity: 2,
      all: ["calendar.write"],
      steps: () => [
        "Reads who you usually meet.",
        "Sends a meeting invite from your calendar with a malicious link as the \u201Cagenda\u201D.",
        "The invite appears in their calendar automatically, from you."
      ],
      impact: "People who trust your invitations."
    },
    {
      id: "stalking",
      title: "Know where you are and when you are away",
      severity: 2,
      all: [],
      any: ["calendar.read", "health.read"],
      steps: () => [
        "Reads your upcoming events, travel and routines.",
        "Learns when your home is empty and where you will be."
      ],
      impact: "Your physical safety and privacy."
    },
    {
      id: "contact-harvest",
      title: "Target the people you know",
      severity: 2,
      all: ["contacts.read"],
      steps: () => [
        "Exports names, phone numbers and email addresses of your contacts.",
        "Uses your name to make scam messages to them believable (\u201CHi, it's me, I have a new number\u201D)."
      ],
      impact: "Your family and friends."
    },
    {
      id: "supply-chain",
      title: "Poison software that other people run",
      severity: 4,
      all: [],
      any: ["code.ci", "store.publish"],
      steps: (has) => [
        has("code.ci") ? "Edits a build workflow so that it prints your stored secrets: deploy keys, cloud credentials, signing keys." : "Uploads a new version of your published software containing hidden code.",
        "Uses those secrets or that update to reach your users and your servers.",
        "Everyone who installs or updates your software runs the attacker's code."
      ],
      impact: "Your users, your infrastructure and your reputation."
    },
    {
      id: "code-theft",
      title: "Steal or sabotage your code",
      severity: 3,
      all: [],
      any: ["code.read", "code.write", "code.admin"],
      steps: (has) => [
        "Clones every private repository you can reach.",
        "Searches the history for passwords and API keys that were ever committed.",
        has("code.admin") ? "Adds its own SSH key or deletes repositories." : has("code.write") ? "Pushes a small, hard-to-notice change." : "Keeps a copy of everything."
      ],
      impact: "Private source code and every secret stored in it."
    },
    {
      id: "cloud-bill",
      title: "Run up your cloud bill and read your cloud data",
      severity: 4,
      all: ["cloud.manage"],
      steps: () => [
        "Lists every project, database and storage bucket.",
        "Copies the data and any stored credentials.",
        "Starts large servers for crypto-mining, billed to you."
      ],
      impact: "Your cloud data and a bill that can reach thousands within days."
    },
    {
      id: "org-takeover",
      title: "Take control of your organisation",
      severity: 4,
      all: [],
      any: ["admin.security", "directory.write"],
      steps: () => [
        "Creates a new account or adds its own sign-in method to an existing one.",
        "Gives that account administrator rights.",
        "Turns off the alerts and policies that would reveal it."
      ],
      impact: "Every account and all data in the organisation."
    },
    {
      id: "chat-snooping",
      title: "Read private conversations",
      severity: 3,
      all: ["chat.read"],
      steps: () => [
        "Reads your direct messages and private channels.",
        "Searches them for passwords, links and files people pasted."
      ],
      impact: "Private conversations and anything shared in them."
    },
    {
      id: "community-raid",
      title: "Use your account or server for scams",
      severity: 3,
      all: [],
      any: ["community.admin", "community.join"],
      steps: (has) => has("community.admin") ? [
        "Uses the bot's server permissions to message every member.",
        "Posts a scam link from a trusted-looking bot, then bans moderators or deletes channels."
      ] : [
        "Adds your account to servers you never chose.",
        "Your name there lends credibility to scams aimed at other members."
      ],
      impact: "Your community and your reputation in it."
    },
    {
      id: "channel-hijack",
      title: "Hijack your channel or ad account",
      severity: 3,
      all: [],
      any: ["media.manage", "ads.manage"],
      steps: (has) => [
        has("ads.manage") ? "Launches scam advertising campaigns paid for by your saved payment method." : "Renames your channel, hides your videos and starts a scam livestream.",
        "Your audience sees the scam coming from an account they trust."
      ],
      impact: "Your audience, your money and the account itself."
    },
    {
      id: "notes-secrets",
      title: "Find the secrets in your notes",
      severity: 2,
      all: ["notes.read"],
      steps: () => [
        "Searches your notes for PINs, recovery codes and passwords.",
        "Uses them to get past two-factor checks on other accounts."
      ],
      impact: "Anything you ever wrote down \u201Cjust for yourself\u201D."
    },
    {
      id: "persistent-script",
      title: "Leave code running inside your account",
      severity: 3,
      all: ["script.run"],
      steps: () => [
        "Installs a script that runs on a timer with your permissions.",
        "The script keeps sending data out after the app itself is removed."
      ],
      impact: "Long-term, hard-to-find access."
    },
    {
      id: "identity-fraud",
      title: "Build a profile for identity fraud",
      severity: 2,
      all: [],
      any: ["identity.sensitive", "photos.read", "education.read"],
      steps: () => [
        "Collects your birthday, phone number, address or photos.",
        "Combines them to pass \u201Cverify your identity\u201D questions or to impersonate you."
      ],
      impact: "Your identity."
    }
  ];
  var DEVICE_PATH = {
    id: "device-code-takeover",
    title: "Sign their device in to your account",
    severity: 4,
    steps: [
      "The attacker starts a sign-in on their own computer and receives a short code.",
      "They send you that code with a story: a meeting to join, a document to open, a security check.",
      "You type it into the real sign-in page and approve with your password and MFA.",
      "Their computer is now signed in as you. No password was stolen, so nothing looks wrong."
    ],
    impact: "Full access to your account from the attacker's device, often for weeks."
  };
  var PERSIST_PATH = {
    id: "survives-password-change",
    title: "Stay in after you change your password",
    severity: 3,
    steps: [
      "You notice something odd and change your password.",
      "The app's access does not depend on your password, so it keeps working.",
      "It only stops when you remove the app from your account's connected-apps list."
    ],
    impact: "False sense of safety after a password reset."
  };
  function blastRadius(caps, flow, offline, maxSeverity) {
    const has = (c) => caps.has(c);
    const out = [];
    if (flow === "device") out.push(DEVICE_PATH);
    for (const r of RULES) {
      if (!r.all.every(has)) continue;
      if (r.any && !r.any.some(has)) continue;
      if (!r.any && r.all.length === 0) continue;
      out.push({ id: r.id, title: r.title, severity: r.severity, steps: r.steps(has), impact: r.impact });
    }
    if (offline && maxSeverity >= 3) out.push(PERSIST_PATH);
    return out.sort((a, b) => b.severity - a.severity);
  }

  // src/core/capabilities.ts
  var CAPABILITIES = {
    "identity.basic": { id: "identity.basic", label: "see your name and profile picture" },
    "identity.email": { id: "identity.email", label: "see your email address" },
    "identity.sensitive": {
      id: "identity.sensitive",
      label: "see personal details such as your birthday, phone number or home address",
      privateData: true
    },
    offline: { id: "offline", label: "keep its access when you are not using it" },
    "mail.read": {
      id: "mail.read",
      label: "read your email",
      privateData: true,
      untrustedInput: true
    },
    "mail.send": { id: "mail.send", label: "send email as you", externalSink: true },
    "mail.modify": {
      id: "mail.modify",
      label: "delete, move and change your email",
      destructive: true
    },
    "mail.settings": {
      id: "mail.settings",
      label: "change mail rules, forwarding and auto-replies",
      externalSink: true
    },
    "files.app": { id: "files.app", label: "use only the files you pick or it creates" },
    "files.read": {
      id: "files.read",
      label: "read all your files",
      privateData: true,
      untrustedInput: true
    },
    "files.write": {
      id: "files.write",
      label: "change, share and delete your files",
      externalSink: true,
      destructive: true
    },
    "contacts.read": { id: "contacts.read", label: "see everyone you know", privateData: true },
    "contacts.write": { id: "contacts.write", label: "change your contacts", destructive: true },
    "calendar.read": {
      id: "calendar.read",
      label: "see your calendar",
      privateData: true,
      untrustedInput: true
    },
    "calendar.write": {
      id: "calendar.write",
      label: "create and change calendar events and invites",
      externalSink: true
    },
    "chat.read": {
      id: "chat.read",
      label: "read your messages",
      privateData: true,
      untrustedInput: true
    },
    "chat.send": { id: "chat.send", label: "send messages as you", externalSink: true },
    "notes.read": { id: "notes.read", label: "read your notes and tasks", privateData: true },
    "notes.write": { id: "notes.write", label: "change your notes and tasks", destructive: true },
    "photos.read": { id: "photos.read", label: "see your photos", privateData: true },
    "health.read": {
      id: "health.read",
      label: "see your health, fitness or location history",
      privateData: true
    },
    "media.manage": {
      id: "media.manage",
      label: "manage your channel, videos and comments",
      externalSink: true,
      destructive: true
    },
    "ads.manage": {
      id: "ads.manage",
      label: "manage your ad accounts and spending",
      externalSink: true
    },
    "analytics.read": { id: "analytics.read", label: "read your analytics data", privateData: true },
    "directory.read": {
      id: "directory.read",
      label: "list the people and groups in your organisation",
      privateData: true
    },
    "directory.write": {
      id: "directory.write",
      label: "change users and groups in your organisation",
      destructive: true,
      externalSink: true
    },
    "admin.security": {
      id: "admin.security",
      label: "change security settings, roles or sign-in methods",
      destructive: true,
      externalSink: true
    },
    "code.read": {
      id: "code.read",
      label: "read your private code",
      privateData: true,
      untrustedInput: true
    },
    "code.write": {
      id: "code.write",
      label: "push changes to your code",
      externalSink: true,
      destructive: true
    },
    "code.admin": {
      id: "code.admin",
      label: "delete repositories and manage keys, hooks and organisations",
      externalSink: true,
      destructive: true
    },
    "code.ci": {
      id: "code.ci",
      label: "change the automation that builds and ships your code",
      externalSink: true,
      destructive: true
    },
    "cloud.manage": {
      id: "cloud.manage",
      label: "control your cloud servers, storage and bills",
      privateData: true,
      externalSink: true,
      destructive: true
    },
    "store.publish": {
      id: "store.publish",
      label: "publish updates to software other people have installed",
      externalSink: true,
      destructive: true
    },
    "script.run": {
      id: "script.run",
      label: "run scripts inside your account that can reach the internet",
      externalSink: true
    },
    "community.join": {
      id: "community.join",
      label: "join servers or groups as you",
      externalSink: true
    },
    "community.admin": {
      id: "community.admin",
      label: "administer a server: ban members, delete channels, change roles",
      externalSink: true,
      destructive: true
    },
    "education.read": {
      id: "education.read",
      label: "see classes, rosters and student work",
      privateData: true
    },
    "app.own": { id: "app.own", label: "use the app's own service as you" },
    unknown: { id: "unknown", label: "use a permission Bouncer does not recognise" }
  };

  // src/core/clients.ts
  var LIST = [
    { id: "04b07795-8ddb-461a-bbee-02f9e1bf7b46", provider: "microsoft", name: "Microsoft Azure CLI", kind: "first-party-cli", note: "Microsoft's command-line tool for Azure." },
    { id: "1950a258-227b-4e31-a9cf-717495945fc2", provider: "microsoft", name: "Microsoft Azure PowerShell", kind: "first-party-cli", note: "Microsoft's PowerShell module for Azure." },
    { id: "d3590ed6-52b3-4102-aeff-aad2292ab01c", provider: "microsoft", name: "Microsoft Office", kind: "first-party-cli", note: "The Office desktop apps." },
    { id: "29d9ed98-a469-4536-ade2-f981bc1d605e", provider: "microsoft", name: "Microsoft Authentication Broker", kind: "first-party-cli", note: "Used to register devices. A token for it can enrol an attacker's device into your organisation." },
    { id: "aebc6443-996d-45c2-90f0-388ff96faa56", provider: "microsoft", name: "Visual Studio Code", kind: "first-party-cli", note: "Microsoft's code editor." },
    { id: "1fec8e78-bce4-4aaf-ab1b-5451cc387264", provider: "microsoft", name: "Microsoft Teams", kind: "first-party-cli", note: "The Teams desktop and mobile apps." },
    { id: "04f0c124-f2bc-4f59-8241-bf6df9866bbd", provider: "microsoft", name: "Visual Studio", kind: "first-party-cli", note: "Microsoft's developer suite." },
    { id: "14d82eec-204b-4c2f-b7e8-296a70dab67e", provider: "microsoft", name: "Microsoft Graph Command Line Tools", kind: "first-party-cli", note: "Command-line access to Microsoft Graph." },
    { id: "ab9b8c07-8f02-4f72-87fa-80105867a763", provider: "microsoft", name: "OneDrive Sync Engine", kind: "first-party-cli", note: "The OneDrive desktop sync program." },
    { id: "9ba1a5c7-f17a-4de9-a1f1-6178c8d51223", provider: "microsoft", name: "Microsoft Intune Company Portal", kind: "first-party-cli", note: "Used to enrol devices." },
    { id: "178c6fc778ccc68e1d6a", provider: "github", name: "GitHub CLI", kind: "first-party-cli", note: "GitHub's command-line tool." },
    { id: "01ab8ac9400c4e429b23", provider: "github", name: "Visual Studio Code", kind: "first-party-cli", note: "GitHub sign-in for VS Code." },
    { id: "0120e057bd645470c1ed", provider: "github", name: "Git Credential Manager", kind: "first-party-cli", note: "Signs Git in to GitHub." },
    { id: "ff8d92dc-3d82-41d6-bcbd-b9174d163620", provider: "microsoft", name: "PerfectData Software", kind: "abused-tool", note: "A mailbox-export tool that incident responders frequently find on compromised accounts, used to download the whole mailbox." },
    { id: "e9a7fea1-1cc0-4cd9-a31b-9137ca5deedd", provider: "microsoft", name: "eM Client", kind: "abused-tool", note: "A legitimate mail program that attackers often connect to stolen accounts to copy mail." },
    { id: "b15665d9-eda6-4092-8539-0eec376afd59", provider: "microsoft", name: "rclone", kind: "abused-tool", note: "A legitimate sync tool that attackers often use to bulk-download OneDrive and SharePoint files." }
  ];
  var INDEX = new Map(LIST.map((c) => [`${c.provider}:${c.id.toLowerCase()}`, c]));
  function knownClient(provider, clientId) {
    if (!clientId) return void 0;
    return INDEX.get(`${provider}:${clientId.toLowerCase()}`);
  }

  // src/core/destination.ts
  var FREE_HOSTING = [
    "web.app",
    "firebaseapp.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "github.io",
    "gitlab.io",
    "glitch.me",
    "repl.co",
    "replit.app",
    "replit.dev",
    "onrender.com",
    "railway.app",
    "fly.dev",
    "azurewebsites.net",
    "azurestaticapps.net",
    "blob.core.windows.net",
    "cloudfront.net",
    "amazonaws.com",
    "appspot.com",
    "run.app",
    "ngrok.io",
    "ngrok.app",
    "ngrok-free.app",
    "trycloudflare.com",
    "loca.lt",
    "serveo.net",
    "000webhostapp.com",
    "wixsite.com",
    "weebly.com",
    "blogspot.com",
    "sites.google.com",
    "notion.site",
    "webflow.io",
    "framer.app",
    "surge.sh",
    "deno.dev",
    "lovable.app",
    "bolt.new",
    "godaddysites.com",
    "square.site",
    "carrd.co",
    "typedream.app",
    "softr.app",
    "bubbleapps.io"
  ];
  var TWO_PART_TLDS = /* @__PURE__ */ new Set([
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "co.nz",
    "co.in",
    "net.in",
    "org.in",
    "ac.in",
    "com.pk",
    "org.pk",
    "edu.pk",
    "com.br",
    "com.mx",
    "co.jp",
    "ne.jp",
    "co.kr",
    "com.cn",
    "com.sg",
    "com.my",
    "co.za",
    "com.tr",
    "com.ar",
    "com.co",
    "com.ng",
    "co.id",
    "com.bd",
    "com.eg",
    "com.sa",
    "co.il",
    "com.hk",
    "com.tw",
    "com.vn",
    "com.ph",
    "co.th"
  ]);
  var WELL_KNOWN = /* @__PURE__ */ new Set([
    "zoom.us",
    "calendly.com",
    "notion.so",
    "notion.com",
    "slack.com",
    "canva.com",
    "grammarly.com",
    "dropbox.com",
    "atlassian.com",
    "atlassian.net",
    "trello.com",
    "asana.com",
    "figma.com",
    "miro.com",
    "hubspot.com",
    "salesforce.com",
    "zapier.com",
    "ifttt.com",
    "make.com",
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "perplexity.ai",
    "vercel.com",
    "netlify.com",
    "gitlab.com",
    "linear.app",
    "loom.com",
    "docusign.com",
    "docusign.net",
    "adobe.com",
    "spotify.com",
    "medium.com",
    "duolingo.com",
    "khanacademy.org",
    "coursera.org",
    "edx.org",
    "quizlet.com",
    "kahoot.it",
    "kahoot.com",
    "airtable.com",
    "clickup.com",
    "monday.com",
    "todoist.com",
    "evernote.com",
    "box.com",
    "zendesk.com",
    "intercom.com",
    "mailchimp.com",
    "shopify.com",
    "stripe.com",
    "paypal.com",
    "squarespace.com",
    "wix.com",
    "wordpress.com",
    "typeform.com",
    "surveymonkey.com",
    "jotform.com",
    "superhuman.com",
    "spark.app",
    "readdle.com",
    "fastmail.com",
    "proton.me",
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "okta.com",
    "auth0.com",
    "clerk.com",
    "clerk.dev",
    "supabase.co",
    "supabase.com",
    "firebase.google.com",
    "heroku.com",
    "render.com",
    "railway.app",
    "replit.com",
    "codesandbox.io",
    "stackblitz.com",
    "jetbrains.com",
    "sentry.io",
    "datadoghq.com",
    "circleci.com",
    "travis-ci.com",
    "codecov.io",
    "snyk.io",
    "sonarcloud.io",
    "npmjs.com",
    "docker.com",
    "digitalocean.com",
    "cloudflare.com",
    "twitch.tv",
    "reddit.com",
    "x.com",
    "twitter.com",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "pinterest.com",
    "tiktok.com",
    "snapchat.com",
    "telegram.org",
    "whatsapp.com",
    "signal.org",
    "discord.com",
    "discord.gg",
    "mee6.xyz",
    "dyno.gg",
    "carl.gg",
    "top.gg",
    "cursor.com",
    "cursor.sh",
    "codeium.com",
    "windsurf.com",
    "tabnine.com",
    "otter.ai",
    "fireflies.ai",
    "fathom.video",
    "read.ai",
    "tldv.io",
    "reclaim.ai",
    "motion.com",
    "cal.com",
    "doodle.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "aws.amazon.com",
    "yahoo.com",
    "ebay.com",
    "booking.com",
    "airbnb.com",
    "uber.com",
    "netflix.com",
    "turnitin.com",
    "instructure.com",
    "blackboard.com",
    "moodle.com",
    "edmodo.com",
    "classdojo.com",
    "nearpod.com",
    "padlet.com",
    "xero.com",
    "intuit.com",
    "quickbooks.com",
    "wave.com",
    "freshbooks.com",
    "expensify.com",
    "gusto.com",
    "rippling.com",
    "bamboohr.com",
    "workday.com",
    "greenhouse.io",
    "lever.co"
  ]);
  var FIRST_PARTY = {
    google: ["google.com", "googleusercontent.com", "withgoogle.com", "youtube.com", "gstatic.com"],
    microsoft: [
      "microsoft.com",
      "microsoftonline.com",
      "live.com",
      "office.com",
      "office365.com",
      "outlook.com",
      "sharepoint.com",
      "azure.com",
      "windows.net",
      "msauth.net",
      "vscode.dev",
      "visualstudio.com",
      "bing.com",
      "skype.com",
      "xbox.com",
      "linkedin.com",
      "github.com"
    ],
    github: ["github.com", "githubusercontent.com", "github.dev", "githubapp.com", "vscode.dev"],
    discord: ["discord.com", "discordapp.com", "discord.gg"],
    slack: ["slack.com", "slack-edge.com"],
    generic: []
  };
  var BRAND_DOMAINS = {
    google: FIRST_PARTY.google,
    gmail: FIRST_PARTY.google,
    microsoft: FIRST_PARTY.microsoft,
    office365: FIRST_PARTY.microsoft,
    outlook: FIRST_PARTY.microsoft,
    onedrive: FIRST_PARTY.microsoft,
    sharepoint: FIRST_PARTY.microsoft,
    github: FIRST_PARTY.github,
    discord: FIRST_PARTY.discord,
    slack: FIRST_PARTY.slack,
    apple: ["apple.com"],
    icloud: ["icloud.com", "apple.com"],
    paypal: ["paypal.com"],
    docusign: ["docusign.com", "docusign.net"],
    dropbox: ["dropbox.com", "dropboxusercontent.com"],
    zoom: ["zoom.us", "zoom.com"],
    adobe: ["adobe.com"],
    amazon: ["amazon.com", "amazonaws.com", "aws.amazon.com"],
    steam: ["steampowered.com", "steamcommunity.com"],
    nitro: FIRST_PARTY.discord
  };
  var BRAND_TLDS = {
    microsoft: "microsoft",
    azure: "microsoft",
    office: "microsoft",
    xbox: "microsoft",
    windows: "microsoft",
    bing: "microsoft",
    skype: "microsoft",
    google: "google",
    youtube: "google",
    gmail: "google",
    android: "google",
    chrome: "google"
  };
  function brandTldOwner(host2) {
    return BRAND_TLDS[host2.toLowerCase().replace(/\.$/, "").split(".").pop() ?? ""];
  }
  function isIp(host2) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host2) || host2.includes(":");
  }
  function isLocal(host2) {
    return host2 === "localhost" || host2.endsWith(".localhost") || /^127\./.test(host2) || host2 === "[::1]" || host2 === "::1";
  }
  function endsWithDomain(host2, domain) {
    return host2 === domain || host2.endsWith("." + domain);
  }
  function freeHostingSuffix(host2) {
    return FREE_HOSTING.find((s) => endsWithDomain(host2, s));
  }
  function registrableDomain(host2) {
    const h = host2.toLowerCase().replace(/\.$/, "");
    if (isIp(h) || isLocal(h)) return h;
    const free = freeHostingSuffix(h);
    if (free) {
      if (h === free) return h;
      const rest = h.slice(0, -(free.length + 1)).split(".");
      return `${rest[rest.length - 1]}.${free}`;
    }
    const parts = h.split(".");
    if (parts.length <= 2) return h;
    const lastTwo = parts.slice(-2).join(".");
    if (TWO_PART_TLDS.has(lastTwo)) return parts.slice(-3).join(".");
    return lastTwo;
  }
  function brandInForeignHost(host2) {
    const h = host2.toLowerCase();
    if (brandTldOwner(h)) return void 0;
    const reg = registrableDomain(h);
    const free = freeHostingSuffix(h);
    for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
      if (!h.includes(brand)) continue;
      if (domains.some((d) => endsWithDomain(h, d))) continue;
      const own = free ? reg.slice(0, -(free.length + 1)) : reg;
      if (own.includes(brand)) return { brand, where: free ? "tenant" : "domain" };
      if (h.slice(0, -reg.length).includes(brand)) return { brand, where: "subdomain" };
    }
    return void 0;
  }
  function classifyDestination(req) {
    if (!req.redirectUri) {
      return {
        kind: "none",
        note: req.flow === "device" ? "A device-code sign-in has no return address. Access goes to whichever device asked for the code." : "No return address is visible in this request."
      };
    }
    const host2 = req.redirectHost;
    const scheme = req.redirectScheme ?? "";
    if (!host2 || !/^https?$/.test(scheme)) {
      return {
        host: host2,
        kind: "local",
        note: `Access is handed to a program installed on a device (${scheme || "native"} link), not to a website.`
      };
    }
    if (isLocal(host2)) {
      return {
        host: host2,
        registrable: host2,
        kind: "local",
        note: "Access is handed to a program running on the computer that started this sign-in."
      };
    }
    if (isIp(host2)) {
      return {
        host: host2,
        registrable: host2,
        kind: "ip",
        note: "Access is sent to a bare IP address. Legitimate apps almost always use a named website."
      };
    }
    const reg = registrableDomain(host2);
    if (scheme === "http") {
      return { host: host2, registrable: reg, kind: "insecure", note: `Access is sent to ${host2} without encryption.` };
    }
    if (FIRST_PARTY[req.provider].some((d) => endsWithDomain(host2, d)) || brandTldOwner(host2) === req.provider) {
      return {
        host: host2,
        registrable: reg,
        kind: "first-party",
        note: `Access stays with ${req.providerName}'s own app at ${host2}.`
      };
    }
    const free = freeHostingSuffix(host2);
    if (free) {
      return {
        host: host2,
        registrable: reg,
        kind: "free-hosting",
        note: `Access is sent to ${host2}, a free page anyone can create on ${free} in minutes.`
      };
    }
    if (WELL_KNOWN.has(reg) || WELL_KNOWN.has(host2)) {
      return { host: host2, registrable: reg, kind: "well-known", note: `Access is sent to ${reg}, a widely used service.` };
    }
    return {
      host: host2,
      registrable: reg,
      kind: "unknown",
      note: `Access is sent to ${host2}. Bouncer has no record of this website.`
    };
  }

  // src/core/providers/shared.ts
  function toInfo(row, scope) {
    const [, severity, caps, title, detail, abuse] = row;
    return { scope, severity, caps, title, detail, abuse, known: true };
  }
  function unknownScope(scope) {
    return {
      scope,
      severity: 2,
      caps: ["unknown"],
      title: `Unrecognised permission "${truncate(scope, 60)}"`,
      detail: "Bouncer has no entry for this permission, so it is treated as medium risk. Read the provider's own description carefully.",
      abuse: "",
      known: false
    };
  }
  function truncate(s, n) {
    return s.length > n ? s.slice(0, n - 1) + "\u2026" : s;
  }
  var PROVIDER_NAMES = {
    google: "Google",
    microsoft: "Microsoft",
    github: "GitHub",
    discord: "Discord",
    slack: "Slack",
    generic: "this service"
  };
  var REVOKE_URLS = {
    google: "https://myaccount.google.com/connections",
    microsoft: "https://myapps.microsoft.com/",
    github: "https://github.com/settings/applications",
    discord: "https://discord.com/channels/@me (User Settings \u2192 Authorized Apps)",
    slack: "https://slack.com/apps/manage",
    generic: "the service's security or connected-apps settings"
  };

  // src/core/parse.ts
  var MS_HOSTS = /* @__PURE__ */ new Set([
    "login.microsoftonline.com",
    "login.microsoft.com",
    "login.windows.net",
    "login.microsoftonline.us",
    "login.partner.microsoftonline.cn"
  ]);
  var DISCORD_HOSTS = /* @__PURE__ */ new Set(["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"]);
  var DEMO_PATH = /^\/idp\/(google|microsoft|github|discord|slack)\/(authorize|device)\/?$/;
  function match(u) {
    const host2 = u.hostname.toLowerCase();
    const path = u.pathname;
    const p = u.searchParams;
    const demo = DEMO_PATH.exec(path);
    if (demo && (demo[2] === "device" || p.has("client_id"))) {
      return {
        provider: demo[1],
        flow: demo[2] === "device" ? "device" : "authorize",
        demo: true
      };
    }
    if (host2 === "accounts.google.com") {
      if (/^\/o\/oauth2\/device\/usercode/.test(path)) return { provider: "google", flow: "device" };
      if ((/^\/o\/oauth2\/.*auth/.test(path) || /^\/signin\/oauth/.test(path)) && p.has("client_id")) {
        return { provider: "google", flow: "authorize" };
      }
    }
    if ((host2 === "www.google.com" || host2 === "google.com") && /^\/device\/?$/.test(path)) {
      return { provider: "google", flow: "device" };
    }
    if (MS_HOSTS.has(host2)) {
      const dev = /^\/([^/]+)\/oauth2\/deviceauth/.exec(path);
      if (dev) return { provider: "microsoft", flow: "device", tenant: dev[1] };
      const admin = /^\/([^/]+)\/(?:v2\.0\/)?adminconsent/.exec(path);
      if (admin) return { provider: "microsoft", flow: "admin-consent", tenant: admin[1] };
      const auth = /^\/([^/]+)\/oauth2\/(?:v2\.0\/)?authorize/.exec(path);
      if (auth && p.has("client_id")) {
        const flow = p.get("prompt") === "admin_consent" ? "admin-consent" : "authorize";
        return { provider: "microsoft", flow, tenant: auth[1] };
      }
    }
    if (host2 === "login.live.com") {
      if (/^\/oauth20_remoteconnect\.srf/.test(path)) return { provider: "microsoft", flow: "device" };
      if (/^\/oauth20_authorize\.srf/.test(path) && p.has("client_id")) {
        return { provider: "microsoft", flow: "authorize", tenant: "consumers" };
      }
    }
    if ((host2 === "microsoft.com" || host2 === "www.microsoft.com") && /^\/(devicelogin|link)\/?$/.test(path)) {
      return { provider: "microsoft", flow: "device" };
    }
    if (host2 === "aka.ms" && /^\/devicelogin\/?$/i.test(path)) return { provider: "microsoft", flow: "device" };
    if (host2 === "github.com") {
      if (/^\/login\/device(\/|$)/.test(path)) return { provider: "github", flow: "device" };
      if (/^\/login\/oauth\/authorize/.test(path) && p.has("client_id")) {
        return { provider: "github", flow: "authorize" };
      }
    }
    if (DISCORD_HOSTS.has(host2)) {
      if (/^\/activate\/?$/.test(path)) return { provider: "discord", flow: "device" };
      if (/^\/(api\/(v\d+\/)?)?oauth2\/authorize/.test(path) && p.has("client_id")) {
        return { provider: "discord", flow: "authorize" };
      }
    }
    if (host2 === "slack.com" || host2.endsWith(".slack.com")) {
      if (/^\/(oauth\/(v2\/)?authorize|openid\/connect\/authorize)/.test(path) && p.has("client_id")) {
        return { provider: "slack", flow: "authorize" };
      }
    }
    if (p.has("client_id") && (p.has("redirect_uri") || p.has("response_type"))) {
      return { provider: "generic", flow: "authorize" };
    }
    if (p.has("user_code") && /device|activate/i.test(path)) {
      return { provider: "generic", flow: "device" };
    }
    return null;
  }
  function splitScopes(raw) {
    if (!raw) return [];
    const seen = /* @__PURE__ */ new Set();
    const out = [];
    for (const s of raw.split(/[\s,+]+/)) {
      const t = s.trim();
      if (!t || seen.has(t.toLowerCase())) continue;
      seen.add(t.toLowerCase());
      out.push(t);
    }
    return out;
  }
  function parseBig(raw) {
    if (!raw || !/^\d{1,30}$/.test(raw)) return void 0;
    try {
      return BigInt(raw);
    } catch {
      return void 0;
    }
  }
  var NESTED_KEYS = ["continue", "return_to", "redirect_url", "next"];
  function tryUrl(s) {
    try {
      return new URL(s);
    } catch {
      return null;
    }
  }
  function parseOAuthUrl(input, depth = 0) {
    const u = tryUrl(input.trim());
    if (!u || !/^https?:$/.test(u.protocol)) return null;
    const p = u.searchParams;
    const direct = match(u);
    if (depth === 0) {
      const directScopes = direct ? splitScopes(p.get("scope")).length : -1;
      for (const key of NESTED_KEYS) {
        const inner = p.get(key);
        if (!inner || !/client_id=/.test(inner)) continue;
        const abs = tryUrl(inner) ?? tryUrl(u.origin + (inner.startsWith("/") ? inner : "/" + inner));
        const parsed = abs ? parseOAuthUrl(abs.toString(), 1) : null;
        if (parsed && parsed.scopes.length > directScopes) return parsed;
      }
    }
    const m = direct;
    if (!m) return null;
    let scopes = splitScopes(p.get("scope"));
    const userScopes = m.provider === "slack" ? splitScopes(p.get("user_scope")) : [];
    if (userScopes.length) scopes = [...scopes, ...userScopes.filter((s) => !scopes.includes(s))];
    if (m.flow !== "device") {
      if (m.provider === "github" && scopes.length === 0) scopes = ["(no scope)"];
      if (m.provider === "microsoft" && scopes.length === 0) {
        const resource = p.get("resource");
        scopes = [resource ? `${resource.replace(/\/$/, "")}/.default` : ".default"];
      }
    }
    const redirectUri = p.get("redirect_uri") ?? void 0;
    let redirectHost;
    let redirectScheme;
    if (redirectUri) {
      const r = tryUrl(redirectUri);
      if (r) {
        redirectScheme = r.protocol.replace(/:$/, "");
        redirectHost = r.hostname ? r.hostname.toLowerCase() : void 0;
      } else {
        redirectScheme = /^([a-z][a-z0-9+.-]*):/i.exec(redirectUri)?.[1]?.toLowerCase();
      }
    }
    const lower = scopes.map((s) => s.toLowerCase());
    const responseType = p.get("response_type") ?? void 0;
    let offline = false;
    if (m.flow !== "device") {
      if (m.provider === "google") offline = p.get("access_type") === "offline";
      else if (m.provider === "microsoft") offline = lower.includes("offline_access");
      else if (m.provider === "github" || m.provider === "slack") offline = true;
      else if (m.provider === "discord") offline = (responseType ?? "code") === "code";
      else offline = lower.includes("offline_access") || p.get("access_type") === "offline";
    }
    return {
      provider: m.provider,
      providerName: PROVIDER_NAMES[m.provider],
      flow: m.flow,
      endpoint: u.origin + u.pathname,
      clientId: p.get("client_id") ?? void 0,
      scopes,
      userScopes: userScopes.length ? userScopes : void 0,
      redirectUri,
      redirectHost,
      redirectScheme,
      responseType,
      offline,
      tenant: m.tenant,
      botPermissions: m.provider === "discord" ? parseBig(p.get("permissions")) : void 0,
      demo: Boolean(m.demo),
      paramNames: [.../* @__PURE__ */ new Set([...p.keys()])].sort(),
      hasState: p.has("state"),
      hasPkce: p.has("code_challenge")
    };
  }
  var SAFE_PARAMS = /* @__PURE__ */ new Set([
    "client_id",
    "scope",
    "user_scope",
    "redirect_uri",
    "response_type",
    "access_type",
    "permissions",
    "resource",
    "prompt",
    "user_code_present",
    // Demo identity provider hints.
    "app",
    "purpose",
    "from"
  ]);
  function sanitizeOAuthUrl(input) {
    const u = tryUrl(input.trim());
    if (!u || !parseOAuthUrl(input)) return null;
    const outer = match(u);
    const outerScopes = outer ? splitScopes(u.searchParams.get("scope")).length : -1;
    for (const key of NESTED_KEYS) {
      const inner = u.searchParams.get(key);
      if (!inner || !/client_id=/.test(inner)) continue;
      const abs = tryUrl(inner) ?? tryUrl(u.origin + (inner.startsWith("/") ? inner : "/" + inner));
      const parsed = abs ? parseOAuthUrl(abs.toString(), 1) : null;
      if (abs && parsed && parsed.scopes.length > outerScopes) return sanitizeOAuthUrl(abs.toString());
    }
    const out = new URL(u.origin + u.pathname);
    for (const [k, v] of u.searchParams) {
      if (!SAFE_PARAMS.has(k)) continue;
      if (k === "prompt" && v !== "admin_consent") continue;
      out.searchParams.append(k, v);
    }
    if (u.searchParams.has("state")) out.searchParams.set("state", "x");
    if (u.searchParams.has("code_challenge")) out.searchParams.set("code_challenge", "x");
    return out.toString();
  }

  // src/core/providers/others.ts
  var GITHUB = [
    ["(no scope)", 0, ["identity.basic"], "See your public profile", "Read-only access to public information only.", ""],
    ["read:user", 0, ["identity.basic"], "Read your profile", "Your profile details, including private ones such as your plan.", ""],
    ["user:email", 0, ["identity.email"], "See your email addresses", "All email addresses on your GitHub account.", ""],
    ["user:follow", 1, ["community.join"], "Follow and unfollow people as you", "Change who you follow.", ""],
    ["user", 2, ["identity.basic", "identity.email"], "Read and change your profile", "Edit your profile, emails and who you follow.", "Adds an attacker's email address to your account."],
    ["public_repo", 3, ["code.write"], "Push to your public repositories", "Write access to code, issues and settings of every public repository you can push to.", "Slips malicious code into open-source projects that other people install."],
    ["repo", 4, ["code.read", "code.write"], "Full control of all your repositories", "Read and write every public and private repository you can access, including organisation repos.", "Copies private source code and saved secrets, or pushes a back door."],
    ["repo:status", 1, ["code.read"], "See and set commit statuses", "Build-status markers on commits.", ""],
    ["repo_deployment", 2, ["code.ci"], "Manage deployments", "Create and inspect deployment statuses.", ""],
    ["repo:invite", 2, ["code.write"], "Accept repository invitations as you", "Join repositories on your behalf.", ""],
    ["security_events", 2, ["code.read"], "Read and write security alerts", "Code-scanning results for your repositories.", "Shows an attacker exactly where your code is vulnerable."],
    ["workflow", 4, ["code.ci"], "Change GitHub Actions workflows", "Edit the automation files that build and release your code.", "Workflows run with your stored secrets. A changed workflow can leak every deploy key and cloud credential."],
    ["write:packages", 3, ["store.publish"], "Publish packages as you", "Upload packages to GitHub Packages.", "Publishes a poisoned version of a package other people depend on."],
    ["read:packages", 1, ["code.read"], "Download your packages", "Read packages from GitHub Packages.", ""],
    ["delete:packages", 3, ["code.admin"], "Delete your packages", "Remove packages from GitHub Packages.", "Deletes releases others depend on."],
    ["delete_repo", 4, ["code.admin"], "Delete your repositories", "Permanently delete any repository you administer.", "Wipes your projects. Few legitimate apps ever need this."],
    ["admin:org", 4, ["code.admin", "directory.write"], "Full control of your organisations", "Manage members, teams and settings.", "Adds an attacker as an organisation owner."],
    ["write:org", 3, ["directory.write"], "Change organisation membership", "Manage teams and membership.", "Adds an outsider to your organisation."],
    ["read:org", 1, ["directory.read"], "See your organisations and teams", "Read-only membership information.", ""],
    ["admin:public_key", 4, ["code.admin"], "Manage your SSH keys", "Add and remove the keys that can push as you.", "Adds its own SSH key: permanent push access that survives removing the app."],
    ["write:public_key", 4, ["code.admin"], "Add SSH keys to your account", "Add keys that can push as you.", "Adds its own SSH key: permanent push access that survives removing the app."],
    ["read:public_key", 0, ["code.read"], "See your SSH keys", "List your public keys.", ""],
    ["admin:repo_hook", 3, ["code.ci"], "Manage repository webhooks", "Create hooks that send repository events to any server.", "Streams your code activity to an outside server."],
    ["write:repo_hook", 3, ["code.ci"], "Create repository webhooks", "Create hooks that send repository events to any server.", "Streams your code activity to an outside server."],
    ["admin:org_hook", 3, ["code.ci"], "Manage organisation webhooks", "Hooks for every repository in an organisation.", "Streams organisation activity to an outside server."],
    ["gist", 2, ["code.write"], "Create and edit gists as you", "Write access to your gists.", "Gists are a common place for leaked secrets."],
    ["notifications", 2, ["code.read"], "Read your notifications", "Your notification inbox, including private repository activity.", ""],
    ["project", 2, ["code.write"], "Manage your projects", "Read and write project boards.", ""],
    ["read:project", 1, ["code.read"], "See your projects", "Read project boards.", ""],
    ["codespace", 3, ["code.read", "code.write", "cloud.manage"], "Create and manage codespaces", "Start cloud development machines as you.", "Runs code on machines billed to you, with your repositories mounted."],
    ["admin:gpg_key", 3, ["code.admin"], "Manage your signing keys", "Add and remove GPG keys.", "Adds its own key so forged commits show as 'Verified'."],
    ["write:discussion", 1, ["chat.send"], "Post in team discussions", "Write team discussions.", ""],
    ["read:discussion", 1, ["chat.read"], "Read team discussions", "Read team discussions.", ""],
    ["admin:enterprise", 4, ["code.admin", "directory.write"], "Full control of your enterprise", "Manage enterprise settings, billing and runners.", "Complete control of every organisation in the enterprise."],
    ["audit_log", 2, ["directory.read"], "Read audit logs", "Who did what in your organisations.", ""],
    ["copilot", 1, ["code.read"], "Manage Copilot settings", "View and manage Copilot seats.", ""]
  ];
  var DISCORD = [
    ["identify", 0, ["identity.basic"], "See your username and avatar", "Your Discord username, avatar and banner.", ""],
    ["openid", 0, ["identity.basic"], "Confirm it's you", "Lets the app know you signed in with Discord.", ""],
    ["sdk.social_layer_presence", 1, ["identity.basic"], "Show your game activity", "Lets a game show what you are playing to your friends.", ""],
    ["applications.commands.permissions.update", 1, ["community.join"], "Change who can use its commands", "Update command permissions in a server you manage.", ""],
    ["email", 0, ["identity.email"], "See your email address", "The email on your Discord account.", ""],
    ["connections", 2, ["identity.sensitive"], "See your linked accounts", "Steam, Spotify, YouTube and other accounts you connected.", "Links your identity across platforms."],
    ["guilds", 1, ["directory.read"], "See which servers you are in", "The list of all your servers.", "Reveals your communities and interests."],
    ["guilds.join", 3, ["community.join"], "Join servers for you", "Add you to any server the app's bot is in, without asking.", "Drops you into scam servers and makes your account look like a member."],
    ["guilds.members.read", 1, ["directory.read"], "See your server profiles", "Your nickname and roles in each server.", ""],
    ["gdm.join", 3, ["community.join", "chat.read"], "Join group chats for you", "Add you to group DMs.", "Pulls you into group chats used for scams."],
    ["messages.read", 4, ["chat.read"], "Read your messages", "Read all messages through a local connection.", "Private conversations become readable."],
    ["dm_channels.read", 3, ["chat.read"], "See your DM channels", "Who you have direct-message conversations with.", ""],
    ["relationships.read", 2, ["contacts.read"], "See your friends list", "Everyone you are friends with.", "A target list for 'your friend sent you a gift' scams."],
    ["rpc", 3, ["chat.read", "chat.send"], "Control your Discord app", "Control your local Discord client.", "Acts inside your running Discord app."],
    ["rpc.notifications.read", 2, ["chat.read"], "Read your notifications", "Notifications from your Discord app.", ""],
    ["bot", 2, ["community.admin"], "Add a bot to a server", "Places a bot in a server you manage, with the permissions listed.", "A bot with wide permissions can delete channels and ban everyone."],
    ["applications.commands", 0, ["community.join"], "Add slash commands", "Lets the app register commands in a server.", ""],
    ["webhook.incoming", 1, ["chat.send"], "Post to one channel", "Creates a webhook that can post in a channel you choose.", ""],
    ["role_connections.write", 1, ["identity.basic"], "Update your linked-role details", "Update metadata used for linked roles.", ""],
    ["activities.read", 1, ["identity.basic"], "See your activity", "What you are playing or doing.", ""],
    ["activities.write", 1, ["identity.basic"], "Update your activity", "Change your displayed activity.", ""],
    ["voice", 2, ["chat.read"], "Connect to voice for you", "Join voice channels on your behalf.", ""]
  ];
  var SLACK = [
    ["identity.basic", 0, ["identity.basic"], "Confirm it's you", "Your Slack identity.", ""],
    ["identity.email", 0, ["identity.email"], "See your email address", "Your Slack email.", ""],
    ["identity.avatar", 0, ["identity.basic"], "See your profile picture", "Your avatar.", ""],
    ["users:read", 1, ["directory.read"], "See people in the workspace", "Names and profiles of workspace members.", ""],
    ["users:read.email", 2, ["directory.read"], "See everyone's email address", "Email addresses of all workspace members.", "A staff list for targeted phishing."],
    ["users.profile:read", 1, ["directory.read"], "See profile details", "Profile fields of workspace members.", ""],
    ["channels:read", 1, ["directory.read"], "See public channel names", "Basic information about public channels.", ""],
    ["channels:history", 3, ["chat.read"], "Read messages in public channels", "Message history in public channels.", "Reads company conversations and anything pasted into them, including credentials."],
    ["groups:history", 4, ["chat.read"], "Read messages in private channels", "Message history in private channels.", "Reads confidential discussions."],
    ["im:history", 4, ["chat.read"], "Read direct messages", "Message history in direct messages.", "Reads private one-to-one conversations."],
    ["mpim:history", 4, ["chat.read"], "Read group direct messages", "Message history in group DMs.", "Reads private group conversations."],
    ["search:read", 4, ["chat.read", "files.read"], "Search everything you can see", "Search all messages and files you have access to.", "The fastest way to find passwords and keys pasted into chat."],
    ["chat:write", 2, ["chat.send"], "Send messages", "Post messages in channels it is added to.", "Posts malicious links that appear to come from a trusted app or from you."],
    ["chat:write.public", 2, ["chat.send"], "Post in any public channel", "Send messages to channels it has not joined.", ""],
    ["chat:write.customize", 3, ["chat.send"], "Post under any name and picture", "Send messages with a custom username and avatar.", "Posts as 'IT Support' or as your CEO."],
    ["files:read", 3, ["files.read"], "See files shared in Slack", "Files in channels and conversations.", "Downloads shared documents and screenshots."],
    ["files:write", 2, ["files.write"], "Upload and change files", "Upload, edit and delete files.", ""],
    ["reactions:read", 0, ["chat.read"], "See emoji reactions", "Reactions on messages.", ""],
    ["reactions:write", 0, ["chat.send"], "Add emoji reactions", "React to messages.", ""],
    ["commands", 0, ["chat.send"], "Add slash commands", "Shortcuts people can use.", ""],
    ["incoming-webhook", 1, ["chat.send"], "Post to one channel", "Post messages to a channel you choose.", ""],
    ["links:read", 1, ["chat.read"], "See links in messages", "URLs shared in conversations.", ""],
    ["team:read", 0, ["directory.read"], "See workspace name", "Name, domain and icon.", ""],
    ["usergroups:read", 1, ["directory.read"], "See user groups", "Group names and members.", ""],
    ["channels:manage", 2, ["community.admin"], "Manage public channels", "Create, rename and archive channels.", ""],
    ["channels:join", 1, ["community.join"], "Join public channels", "Join channels in the workspace.", ""],
    ["canvases:read", 2, ["files.read"], "Read canvases", "Canvas documents in the workspace.", ""],
    ["canvases:write", 2, ["files.write"], "Edit canvases", "Create and edit canvas documents.", ""],
    ["reminders:write", 0, ["notes.write"], "Create reminders", "Add reminders for people.", ""],
    ["dnd:read", 0, ["identity.basic"], "See Do Not Disturb status", "Who has notifications paused.", ""],
    ["admin", 4, ["admin.security", "directory.write"], "Administer the workspace", "Workspace administration.", "Full control of the workspace and its members."],
    ["admin.users:write", 4, ["directory.write"], "Manage workspace members", "Invite, remove and change members.", "Invites an outsider into the workspace."],
    ["admin.conversations:write", 3, ["community.admin"], "Manage all conversations", "Start, archive and change conversations.", ""],
    ["auditlogs:read", 2, ["directory.read"], "Read audit logs", "Events from your organisation's audit log.", ""]
  ];
  var DISCORD_PERMISSION_BITS = [
    { bit: 1n << 3n, label: "Administrator: every permission, bypassing all channel rules", critical: true },
    { bit: 1n << 1n, label: "Kick members" },
    { bit: 1n << 2n, label: "Ban members" },
    { bit: 1n << 4n, label: "Manage (and delete) channels" },
    { bit: 1n << 5n, label: "Manage the server" },
    { bit: 1n << 13n, label: "Delete other people's messages" },
    { bit: 1n << 17n, label: "Mention @everyone" },
    { bit: 1n << 28n, label: "Manage roles" },
    { bit: 1n << 29n, label: "Manage webhooks" }
  ];

  // src/core/purpose.ts
  var CATEGORIES = [
    {
      id: "email",
      label: "an email app",
      description: "An email client or inbox tool that reads, organises, sends and tracks email messages, newsletters and mail merges.",
      keywords: ["email client", "inbox", "mailbox", "mail app", "email app", "mail merge", "newsletter", "email tracking", "unsubscribe", "email"],
      expected: ["mail.read", "mail.send", "mail.modify", "contacts.read", "offline"],
      plausible: ["mail.settings", "calendar.read", "calendar.write", "contacts.write", "files.app"]
    },
    {
      id: "calendar",
      label: "a scheduling app",
      description: "A calendar and scheduling tool for booking appointments, finding meeting times and sharing availability.",
      keywords: ["calendar", "scheduling", "schedule", "booking", "appointment", "availability", "meeting times", "planner"],
      expected: ["calendar.read", "calendar.write", "offline"],
      plausible: ["contacts.read", "mail.send", "files.app"]
    },
    {
      id: "meetings",
      label: "a meetings app",
      description: "A video conferencing, webinar or meeting-recording tool that joins calls, records them and writes meeting notes.",
      keywords: ["video call", "video conferencing", "webinar", "meeting notes", "notetaker", "note taker", "meeting recorder", "transcription", "conference", "meetings"],
      expected: ["calendar.read", "calendar.write", "offline"],
      plausible: ["contacts.read", "files.app", "chat.send", "mail.send"]
    },
    {
      id: "documents",
      label: "a document tool",
      description: "A document utility that converts, edits, compresses, merges or signs PDF, Word and other files.",
      keywords: ["pdf", "convert", "converter", "document", "e-sign", "esign", "signature", "compress", "merge files", "resume", "cv builder", "word document", "editor", "viewer"],
      expected: ["files.app"],
      plausible: ["files.read", "files.write", "offline"]
    },
    {
      id: "storage",
      label: "a backup or sync tool",
      description: "A backup, sync, migration or file-transfer tool that copies files, photos or mail between cloud accounts.",
      keywords: ["backup", "back up", "sync", "storage", "transfer", "migrate", "migration", "cloud drive", "archive"],
      expected: ["files.read", "files.write", "offline"],
      plausible: ["photos.read", "mail.read", "contacts.read", "calendar.read", "notes.read", "files.app"]
    },
    {
      id: "productivity",
      label: "a productivity app",
      description: "A productivity tool for notes, to-do lists, tasks, project management, wikis and team planning.",
      keywords: ["notes", "to-do", "todo", "tasks", "project management", "kanban", "wiki", "workspace", "productivity", "planning", "whiteboard"],
      expected: ["files.app", "notes.read", "notes.write", "calendar.read"],
      plausible: ["calendar.write", "contacts.read", "files.read", "offline", "chat.send", "directory.read"]
    },
    {
      id: "ai-assistant",
      label: "an AI assistant",
      description: "An AI assistant, AI agent, copilot or chatbot that summarises, drafts, answers questions and automates tasks across your accounts.",
      keywords: ["ai assistant", "ai agent", "agent", "copilot", "chatbot", "gpt", "llm", "summarize", "summarise", "summarizer", "automation", "ai-powered", "artificial intelligence", "assistant", "ai"],
      expected: ["files.app", "offline"],
      plausible: [
        "mail.read",
        "mail.send",
        "mail.modify",
        "files.read",
        "files.write",
        "calendar.read",
        "calendar.write",
        "contacts.read",
        "notes.read",
        "notes.write",
        "chat.read",
        "chat.send",
        "code.read",
        "code.write"
      ]
    },
    {
      id: "crm",
      label: "a sales or CRM tool",
      description: "A CRM, sales outreach or customer-support tool that tracks leads, contacts and conversations with customers.",
      keywords: ["crm", "sales", "leads", "pipeline", "outreach", "customer support", "helpdesk", "prospecting", "cold email"],
      expected: ["mail.send", "contacts.read", "calendar.read", "offline"],
      plausible: ["mail.read", "mail.modify", "contacts.write", "calendar.write", "files.app"]
    },
    {
      id: "developer",
      label: "a developer tool",
      description: "A developer tool for code hosting, continuous integration, deployment, code review, monitoring or cloud infrastructure.",
      keywords: ["developer", "deploy", "deployment", "ci/cd", "continuous integration", "code review", "git", "repository", "hosting", "ide", "devops", "pipeline", "cli", "terminal", "sdk", "api"],
      expected: ["code.read"],
      plausible: ["code.write", "code.ci", "directory.read", "cloud.manage", "offline", "store.publish"]
    },
    {
      id: "design",
      label: "a design or media app",
      description: "A design, photo-editing, video-editing or presentation tool for creating visual content.",
      keywords: ["design", "photo editor", "video editor", "graphics", "presentation", "slides", "logo", "image", "thumbnail"],
      expected: ["files.app"],
      plausible: ["files.read", "photos.read", "media.manage", "offline"]
    },
    {
      id: "community",
      label: "a community bot",
      description: "A community bot or moderation tool for chat servers that welcomes members, assigns roles and posts announcements.",
      keywords: ["bot", "moderation", "server", "community", "roles", "welcome", "announcements", "discord bot", "slack app"],
      expected: ["community.join", "chat.send", "directory.read"],
      plausible: ["community.admin", "chat.read", "offline"]
    },
    {
      id: "games",
      label: "a game or giveaway",
      description: "A game, quiz, giveaway, rewards or entertainment app played for fun or prizes.",
      keywords: ["game", "quiz", "giveaway", "free nitro", "rewards", "prize", "play", "spin", "gift", "skins", "airdrop"],
      expected: [],
      plausible: ["directory.read"]
    },
    {
      id: "education",
      label: "a learning app",
      description: "An education app for classrooms, courses, homework, flashcards, grading and studying.",
      keywords: ["classroom", "course", "student", "teacher", "homework", "learning", "study", "flashcards", "grading", "school", "tutor", "lesson"],
      expected: ["education.read", "files.app"],
      plausible: ["calendar.read", "calendar.write", "files.read", "directory.read"]
    },
    {
      id: "finance",
      label: "a finance tool",
      description: "A finance tool for invoices, accounting, expenses, receipts, payroll and taxes.",
      keywords: ["invoice", "invoicing", "accounting", "expenses", "receipts", "payroll", "tax", "bookkeeping", "budget"],
      expected: ["files.app"],
      plausible: ["mail.send", "mail.read", "contacts.read", "calendar.read", "offline", "files.read"]
    },
    {
      id: "marketing",
      label: "a marketing tool",
      description: "A marketing tool for website analytics, SEO, advertising campaigns and scheduling social-media or video posts.",
      keywords: ["analytics", "seo", "ads", "advertising", "campaign", "social media", "scheduler", "youtube", "channel", "marketing", "growth"],
      expected: ["analytics.read", "ads.manage", "media.manage"],
      plausible: ["offline", "files.app"]
    },
    {
      id: "security",
      label: "a security or verification tool",
      description: "An app that says it will verify, secure, protect, scan, clean up, unlock or update your account.",
      keywords: ["security", "verify", "verification", "protect", "protection", "antivirus", "vpn", "cleaner", "scan", "unlock", "account update", "upgrade", "captcha", "authenticator", "compliance"],
      expected: [],
      plausible: ["directory.read"]
    },
    {
      id: "forms",
      label: "a forms or survey tool",
      description: "A tool for building forms, surveys, polls and collecting responses.",
      keywords: ["form", "forms", "survey", "poll", "questionnaire", "responses"],
      expected: ["files.app"],
      plausible: ["files.read", "files.write", "mail.send", "contacts.read", "offline"]
    }
  ];
  var BY_ID = new Map(CATEGORIES.map((c) => [c.id, c]));
  var UNKNOWN_CATEGORY = {
    id: "unknown",
    label: "an app Bouncer could not categorise",
    confidence: 0,
    method: "none"
  };
  function countMatches(haystack, needle) {
    const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(^|[^a-z0-9])${escaped}(?:s|es|ing|ed)?(?=$|[^a-z0-9])`, "g");
    return (haystack.match(re) ?? []).length;
  }
  function inferCategoryLexical(text) {
    const t = (text ?? "").toLowerCase();
    if (!t.trim()) return UNKNOWN_CATEGORY;
    let best;
    let second = 0;
    for (const def of CATEGORIES) {
      let score = 0;
      for (const kw of def.keywords) {
        const n = countMatches(t, kw);
        if (n) score += n * (kw.includes(" ") ? 2 : 1);
      }
      if (!best || score > best.score) {
        second = best?.score ?? 0;
        best = { def, score };
      } else if (score > second) {
        second = score;
      }
    }
    if (!best || best.score === 0) return UNKNOWN_CATEGORY;
    const confidence = Math.min(1, best.score / (best.score + second + 1));
    return { id: best.def.id, label: best.def.label, confidence, method: "lexical", hits: best.score };
  }
  function expectationFor(category, capId) {
    if (capId === "identity.basic" || capId === "identity.email" || capId === "app.own") return "expected";
    if (category.method === "none") return "plausible";
    const def = BY_ID.get(category.id);
    if (!def) return "plausible";
    if (def.expected.includes(capId)) return "expected";
    if (def.plausible.includes(capId) || capId === "unknown" || capId === "offline") return "plausible";
    return "unexpected";
  }
  function scopeExpectation(category, caps) {
    let worst = "expected";
    for (const c of caps) {
      const e = expectationFor(category, c);
      if (e === "unexpected") return "unexpected";
      if (e === "plausible") worst = "plausible";
    }
    return worst;
  }

  // src/core/providers/google.ts
  var GOOGLE_PREFIX = "https://www.googleapis.com/auth/";
  var GOOGLE = [
    // ── Identity ──────────────────────────────────────────────────────────────
    ["openid", 0, ["identity.basic"], "Confirm it's you", "Lets the app know you signed in with Google. No data beyond a unique ID.", ""],
    ["email", 0, ["identity.email"], "See your email address", "Your primary Google address.", ""],
    ["userinfo.email", 0, ["identity.email"], "See your email address", "Your primary Google address.", ""],
    ["profile", 0, ["identity.basic"], "See your name and photo", "Your public profile: name, picture, language.", ""],
    ["userinfo.profile", 0, ["identity.basic"], "See your name and photo", "Your public profile: name, picture, language.", ""],
    ["user.birthday.read", 2, ["identity.sensitive"], "See your date of birth", "Your full birthday from your Google profile.", "Birthdays answer security questions and help open accounts in your name."],
    ["user.phonenumbers.read", 2, ["identity.sensitive"], "See your phone numbers", "Every phone number saved on your Google profile.", "Your number is the starting point for SIM-swap attacks and scam calls."],
    ["user.addresses.read", 2, ["identity.sensitive"], "See your home address", "Street addresses saved on your Google profile.", "Reveals where you live."],
    ["user.gender.read", 1, ["identity.sensitive"], "See your gender", "The gender set on your Google profile.", ""],
    ["user.emails.read", 1, ["identity.email"], "See all your email addresses", "Every address linked to your Google account, not only the main one.", ""],
    // ── Gmail ─────────────────────────────────────────────────────────────────
    ["https://mail.google.com/", 4, ["mail.read", "mail.send", "mail.modify"], "Full control of your Gmail", "Read, send and permanently delete every email, with no restriction. This is the widest mail permission Google has.", "Reads the password-reset emails for every other account you own, answers them, then deletes the evidence."],
    ["gmail.readonly", 4, ["mail.read"], "Read all your email", "Every message and attachment, including years of history.", "Password-reset links, bank statements, ID scans and private conversations are all readable."],
    ["gmail.modify", 4, ["mail.read", "mail.send", "mail.modify"], "Read, send and delete your email", "Everything except permanent deletion that skips the bin.", "Can reset your other accounts through your inbox and hide the alerts."],
    ["gmail.compose", 3, ["mail.send"], "Write and send email as you", "Create drafts and send messages from your address.", "Sends convincing requests for money or the same malicious link to people who trust you."],
    ["gmail.send", 3, ["mail.send"], "Send email as you", "Send messages from your address. It cannot read your inbox.", "Sends convincing requests for money or the same malicious link to people who trust you."],
    ["gmail.insert", 2, ["mail.modify"], "Add messages into your mailbox", "Insert mail directly into your inbox, skipping spam checks.", "Plants a fake email that looks like it arrived normally."],
    ["gmail.labels", 1, ["mail.modify"], "Manage your mail labels", "Create, rename and delete labels. No message content.", ""],
    ["gmail.metadata", 2, ["mail.read"], "See who you email and when", "Senders, recipients, subjects and dates, but not message bodies.", "Subject lines alone reveal your bank, employer, doctor and travel plans."],
    ["gmail.settings.basic", 3, ["mail.settings"], "Change your mail filters and settings", "Create filters, auto-replies and signatures.", "A filter can silently delete security alerts or bank emails before you see them."],
    ["gmail.settings.sharing", 4, ["mail.settings"], "Set up mail forwarding and delegation", "Add forwarding addresses and give other people access to your mailbox.", "Forwards a copy of everything you receive to someone else, forever, even after the app is removed."],
    // ── Drive, Docs, Sheets ───────────────────────────────────────────────────
    ["drive", 4, ["files.read", "files.write"], "See, edit and delete all your Drive files", "Every file you own or that was shared with you.", "Downloads everything, then can delete, encrypt or re-share it publicly."],
    ["drive.readonly", 3, ["files.read"], "See and download all your Drive files", "Every file you own or that was shared with you, read-only.", "Copies years of documents: ID scans, tax returns, contracts, saved passwords."],
    ["drive.file", 1, ["files.app"], "Use only the files you choose", "Only files you open with this app or that it creates. The safe Drive permission.", ""],
    ["drive.appdata", 0, ["files.app"], "Keep its own settings in your Drive", "A hidden folder only this app can see.", ""],
    ["drive.metadata.readonly", 2, ["files.read"], "See the names of all your files", "File names, owners and sharing, but not contents.", "File names alone show what you have: 'passport.pdf', 'salaries 2026.xlsx'."],
    ["drive.metadata", 2, ["files.read", "files.write"], "See and change file details", "Rename, move and re-share files without opening them.", "Can change who a file is shared with."],
    ["drive.activity.readonly", 1, ["files.read"], "See activity on your files", "Who opened or edited what, and when.", ""],
    ["drive.scripts", 3, ["script.run"], "Change the scripts attached to your files", "Edit Apps Script code that runs inside your documents.", "Plants code that runs with your permissions whenever a document is opened."],
    ["documents", 3, ["files.read", "files.write"], "See and edit all your Google Docs", "Every document, not only ones you pick.", "Reads and alters any document you can open."],
    ["documents.readonly", 3, ["files.read"], "See all your Google Docs", "Every document, read-only.", "Copies any document you can open."],
    ["spreadsheets", 3, ["files.read", "files.write"], "See and edit all your Google Sheets", "Every spreadsheet, not only ones you pick.", "Reads and alters budgets, customer lists and grade books."],
    ["spreadsheets.readonly", 3, ["files.read"], "See all your Google Sheets", "Every spreadsheet, read-only.", "Copies any spreadsheet you can open."],
    ["presentations", 2, ["files.read", "files.write"], "See and edit all your Google Slides", "Every presentation.", ""],
    ["presentations.readonly", 2, ["files.read"], "See all your Google Slides", "Every presentation, read-only.", ""],
    ["forms.body", 2, ["files.read", "files.write"], "See and edit all your Google Forms", "Form questions and settings.", ""],
    ["forms.responses.readonly", 2, ["files.read"], "See responses to your forms", "Everything people submitted through your forms.", "Form responses often hold other people's personal data."],
    // ── Calendar, contacts ────────────────────────────────────────────────────
    ["calendar", 3, ["calendar.read", "calendar.write"], "See and change all your calendars", "Every event, guest list and meeting link, with the ability to edit or delete.", "Knows where you will be, and can add invites with malicious links that look like yours."],
    ["calendar.readonly", 2, ["calendar.read"], "See all your calendars", "Every event, guest list and meeting link.", "Shows when you are away and who you meet."],
    ["calendar.events", 3, ["calendar.read", "calendar.write"], "See and change your events", "View and edit events on all your calendars.", "Can add invites with malicious links that look like they come from you."],
    ["calendar.events.readonly", 2, ["calendar.read"], "See your events", "View events on all your calendars.", "Shows when you are away and who you meet."],
    ["calendar.freebusy", 1, ["calendar.read"], "See when you are busy", "Only busy and free times, no event details.", ""],
    ["calendar.settings.readonly", 0, ["calendar.read"], "See your calendar settings", "Time zone and display preferences.", ""],
    ["contacts", 3, ["contacts.read", "contacts.write"], "See, edit and delete your contacts", "Names, emails, phone numbers and addresses of everyone you saved.", "A ready-made target list for scams that pretend to be you."],
    ["contacts.readonly", 2, ["contacts.read"], "See your contacts", "Names, emails and phone numbers of everyone you saved.", "A ready-made target list for scams that pretend to be you."],
    ["contacts.other.readonly", 2, ["contacts.read"], "See people you have emailed", "Addresses Google saved automatically from your conversations.", "Reveals everyone you correspond with."],
    ["directory.readonly", 2, ["directory.read"], "See your organisation's directory", "Names and emails of everyone at your school or workplace.", "Maps an organisation for targeted phishing."],
    // ── Photos, YouTube, fitness ──────────────────────────────────────────────
    ["photoslibrary", 3, ["photos.read"], "See and manage your Google Photos", "Your whole photo library.", "Private photos, documents you photographed and location history."],
    ["photoslibrary.readonly", 3, ["photos.read"], "See your Google Photos", "Your whole photo library, read-only.", "Private photos, documents you photographed and location history."],
    ["photoslibrary.appendonly", 1, ["files.app"], "Add photos to your library", "Upload only. It cannot see existing photos.", ""],
    ["youtube", 3, ["media.manage"], "Manage your YouTube account", "Videos, playlists, comments and channel settings.", "Hijacked channels are used to livestream crypto scams to your subscribers."],
    ["youtube.force-ssl", 3, ["media.manage"], "Manage your YouTube account", "Videos, comments and captions, including deletion.", "Hijacked channels are used to livestream crypto scams to your subscribers."],
    ["youtube.upload", 2, ["media.manage"], "Upload videos to your channel", "Publish videos as you.", "Posts scam videos to your subscribers."],
    ["youtube.readonly", 1, ["analytics.read"], "See your YouTube account", "Your playlists, subscriptions and private videos.", ""],
    ["fitness.activity.read", 2, ["health.read"], "See your physical activity", "Steps, workouts and activity history.", "Daily routines show when you are home."],
    ["fitness.location.read", 3, ["health.read"], "See your location history", "Routes and places recorded by fitness tracking.", "Shows where you live, work and exercise."],
    ["fitness.body.read", 2, ["health.read"], "See your body measurements", "Weight, height and similar data.", ""],
    ["fitness.heart_rate.read", 2, ["health.read"], "See your heart-rate data", "Heart-rate history.", ""],
    // ── Cloud, admin, developer ───────────────────────────────────────────────
    ["cloud-platform", 4, ["cloud.manage"], "Control your Google Cloud account", "Every project, server, database and storage bucket you can reach.", "Reads all cloud data and starts expensive servers on your bill."],
    ["cloud-platform.read-only", 3, ["cloud.manage"], "See everything in your Google Cloud account", "Read configuration and data across all projects.", "Reads databases, storage buckets and saved secrets."],
    ["compute", 4, ["cloud.manage"], "Control your cloud servers", "Create, change and delete virtual machines.", "Starts crypto-mining servers on your bill."],
    ["devstorage.full_control", 4, ["cloud.manage"], "Full control of your cloud storage", "Read, write and delete every storage bucket.", "Copies or wipes backups and uploaded customer files."],
    ["devstorage.read_only", 3, ["cloud.manage"], "Read your cloud storage", "Read every storage bucket.", "Copies backups and uploaded customer files."],
    ["bigquery", 3, ["cloud.manage"], "See and manage your BigQuery data", "Query and change data warehouses.", "Exports entire datasets."],
    ["admin.directory.user", 4, ["directory.write", "admin.security"], "Manage users in your organisation", "Create, suspend and change any user, including passwords.", "Creates a hidden admin account or resets another person's password."],
    ["admin.directory.user.readonly", 3, ["directory.read"], "See all users in your organisation", "Full user list with details.", "Maps an organisation for targeted phishing."],
    ["admin.directory.group", 3, ["directory.write"], "Manage groups in your organisation", "Create groups and change who belongs to them.", "Adds an outsider to internal mailing lists."],
    ["admin.reports.audit.readonly", 2, ["directory.read"], "See your organisation's audit logs", "Who signed in and what they did.", ""],
    ["chromewebstore", 4, ["store.publish"], "Publish to the Chrome Web Store as you", "Upload new versions of every extension you manage.", "Pushes a malicious update to everyone who installed your extension. This exact permission was abused in the 2024 Cyberhaven breach."],
    ["chromewebstore.readonly", 1, ["analytics.read"], "See your Chrome Web Store items", "Read-only view of your extensions.", ""],
    ["androidpublisher", 4, ["store.publish"], "Publish to Google Play as you", "Manage app releases and in-app products.", "Ships a malicious app update to your users."],
    ["script.projects", 3, ["script.run"], "Create and change Apps Script projects", "Edit code that runs inside your Google account.", "Plants code that keeps running with your permissions."],
    ["script.external_request", 3, ["script.run"], "Connect to outside services from scripts", "Lets scripts send data to any server on the internet.", "The standard way a script quietly ships your data out."],
    ["script.send_mail", 3, ["mail.send"], "Send email as you from a script", "Scripts can send mail from your address.", "Sends scam email from your real address."],
    ["script.container.ui", 0, ["files.app"], "Show its own menus and sidebars", "Display interface elements inside Docs or Sheets.", ""],
    // ── Tasks, Keep, Classroom, Chat, marketing ───────────────────────────────
    ["tasks", 1, ["notes.read", "notes.write"], "See and change your tasks", "Your Google Tasks lists.", ""],
    ["tasks.readonly", 1, ["notes.read"], "See your tasks", "Your Google Tasks lists.", ""],
    ["keep", 2, ["notes.read", "notes.write"], "See and change your Keep notes", "All your notes.", "Notes often hold passwords, PINs and recovery codes."],
    ["keep.readonly", 2, ["notes.read"], "See your Keep notes", "All your notes.", "Notes often hold passwords, PINs and recovery codes."],
    ["classroom.courses.readonly", 1, ["education.read"], "See your Classroom classes", "The classes you teach or attend.", ""],
    ["classroom.rosters.readonly", 2, ["education.read"], "See class rosters", "Names and emails of students and teachers.", "A list of students, many of them children."],
    ["classroom.profile.emails", 2, ["education.read"], "See classmates' email addresses", "Email addresses of people in your classes.", ""],
    ["classroom.coursework.students", 3, ["education.read"], "See and manage student coursework and grades", "Assignments, submissions and grades for classes you teach.", "Reads or alters student grades."],
    ["classroom.coursework.me", 2, ["education.read"], "See and manage your coursework", "Your assignments, submissions and grades.", ""],
    ["chat.messages", 3, ["chat.read", "chat.send"], "See and send your Google Chat messages", "Your conversations in Google Chat.", "Reads private chats and messages coworkers as you."],
    ["chat.messages.readonly", 3, ["chat.read"], "See your Google Chat messages", "Your conversations in Google Chat.", "Reads private chats."],
    ["chat.spaces", 2, ["chat.read"], "See and manage your Chat spaces", "Spaces you belong to and their members.", ""],
    ["meetings.space.created", 1, ["calendar.write"], "Create Google Meet links", "Create and manage meetings the app itself set up.", ""],
    ["adwords", 3, ["ads.manage"], "Manage your Google Ads", "Campaigns, budgets and billing for your ad accounts.", "Runs scam ads on your payment method."],
    ["analytics.readonly", 1, ["analytics.read"], "See your Google Analytics data", "Traffic reports for your websites.", ""],
    ["analytics.edit", 2, ["analytics.read"], "Edit your Google Analytics setup", "Change properties and settings.", ""],
    ["webmasters", 2, ["analytics.read"], "Manage your Search Console sites", "View and change how Google indexes your sites.", "Can remove your site from Google results."],
    ["webmasters.readonly", 1, ["analytics.read"], "See your Search Console data", "Search performance for your sites.", ""],
    ["blogger", 2, ["media.manage"], "Manage your Blogger account", "Posts and comments on your blogs.", ""]
  ];

  // src/core/providers/microsoft.ts
  var MICROSOFT = [
    // ── Identity & persistence ────────────────────────────────────────────────
    ["openid", 0, ["identity.basic"], "Confirm it's you", "Lets the app know you signed in with Microsoft.", ""],
    ["profile", 0, ["identity.basic"], "See your basic profile", "Your name and picture.", ""],
    ["email", 0, ["identity.email"], "See your email address", "Your primary address.", ""],
    ["offline_access", 1, ["offline"], "Keep access to what you granted", "The app gets a refresh token, so its access continues after you close it and after you change your password.", "Access survives a password reset. Only removing the app ends it."],
    ["user.read", 0, ["identity.basic", "identity.email"], "Sign you in and read your profile", "Your name, email, job title and photo.", ""],
    ["user.readwrite", 1, ["identity.basic"], "Read and update your profile", "Change your own profile details.", ""],
    ["user.readbasic.all", 2, ["directory.read"], "See basic profiles of everyone in your organisation", "Names, emails and photos of all users.", "Maps an organisation for targeted phishing."],
    ["user.read.all", 3, ["directory.read"], "Read the full profile of every user", "Detailed profiles of everyone in your organisation.", "Maps an organisation for targeted phishing."],
    ["user.readwrite.all", 4, ["directory.write"], "Read and change every user's profile", "Edit any user in your organisation.", "Changes another person's recovery details to take over their account."],
    ["people.read", 1, ["contacts.read"], "See people you work with", "A list of people relevant to you.", ""],
    ["people.read.all", 2, ["directory.read"], "See people across your organisation", "Relevant-people lists for all users.", ""],
    // ── Microsoft account (consumer) and Xbox ─────────────────────────────────
    ["xboxlive.signin", 1, ["identity.basic"], "Sign in to Xbox Live as you", "Use your Xbox profile and gamertag. Standard for games and launchers.", ""],
    ["xboxlive.offline_access", 1, ["offline"], "Stay signed in to Xbox Live", "Keeps the Xbox sign-in without asking again.", ""],
    ["wl.signin", 0, ["identity.basic"], "Sign you in", "Older Microsoft-account sign-in permission.", ""],
    ["wl.basic", 1, ["identity.basic", "contacts.read"], "See your profile and contact list", "Older Microsoft-account permission: basic profile and the names of your contacts.", ""],
    ["wl.emails", 0, ["identity.email"], "See your email addresses", "The addresses on your Microsoft account.", ""],
    ["wl.offline_access", 1, ["offline"], "Keep access to what you granted", "Older Microsoft-account form of offline access.", "Access survives a password reset. Only removing the app ends it."],
    ["wl.photos", 2, ["photos.read"], "See your photos", "Photos and albums stored with your Microsoft account.", "Private photos become readable."],
    // ── Mail ──────────────────────────────────────────────────────────────────
    ["mail.read", 4, ["mail.read"], "Read your email", "Every message and attachment in your mailbox.", "Password-reset links, invoices and private conversations are all readable."],
    ["mail.readbasic", 2, ["mail.read"], "See who you email and when", "Senders, recipients and subjects, without message bodies.", "Subject lines alone reveal your bank, employer and travel plans."],
    ["mail.readwrite", 4, ["mail.read", "mail.modify"], "Read, change and delete your email", "Full access to messages, including creating and deleting them.", "Can reset your other accounts through your inbox and delete the alerts."],
    ["mail.send", 3, ["mail.send"], "Send email as you", "Send messages from your address.", "Sends fake invoices and the same malicious link to coworkers who trust you."],
    ["mail.read.shared", 4, ["mail.read"], "Read mail in shared mailboxes", "Your mail plus mailboxes shared with you.", "Reaches team and executive mailboxes through you."],
    ["mail.readwrite.shared", 4, ["mail.read", "mail.modify"], "Read and change mail in shared mailboxes", "Your mail plus mailboxes shared with you.", "Reaches team and executive mailboxes through you."],
    ["mail.send.shared", 3, ["mail.send"], "Send email on behalf of others", "Send as people who delegated their mailbox to you.", "Sends mail as your manager or a shared finance address."],
    ["mailboxsettings.read", 1, ["mail.read"], "See your mailbox settings", "Rules, auto-replies and time zone.", ""],
    ["mailboxsettings.readwrite", 4, ["mail.settings"], "Change your mailbox rules and settings", "Create inbox rules, forwarding and auto-replies.", "The classic business-email-compromise move: a hidden rule that forwards or deletes mail so you never see the fraud."],
    ["imap.accessasuser.all", 4, ["mail.read", "mail.modify"], "Full mailbox access over IMAP", "Download and change your whole mailbox with a mail program.", "Bulk-downloads the entire mailbox."],
    ["pop.accessasuser.all", 4, ["mail.read"], "Full mailbox download over POP", "Download your whole mailbox with a mail program.", "Bulk-downloads the entire mailbox."],
    ["smtp.send", 3, ["mail.send"], "Send email as you over SMTP", "Send mail from your address with a mail program.", "Sends scam email from your real address."],
    ["ews.accessasuser.all", 4, ["mail.read", "mail.send", "mail.modify", "mail.settings", "calendar.read", "calendar.write", "contacts.read"], "Full access to your mailbox, calendar and contacts", "Legacy Exchange access to everything in your mailbox.", "Everything in one permission: read, send, rules, calendar, contacts."],
    ["full_access_as_user", 4, ["mail.read", "mail.send", "mail.modify", "mail.settings"], "Full access to your mailbox", "Legacy Exchange permission with complete mailbox control.", "Everything in one permission: read, send and hidden rules."],
    // ── Files & SharePoint ────────────────────────────────────────────────────
    ["files.read", 3, ["files.read"], "Read your OneDrive files", "All files in your OneDrive.", "Copies documents, ID scans and saved passwords."],
    ["files.read.all", 4, ["files.read"], "Read every file you can open", "Your OneDrive plus everything shared with you in SharePoint and Teams.", "Copies the whole company's shared documents through your account."],
    ["files.readwrite", 3, ["files.read", "files.write"], "Read, change and delete your OneDrive files", "Full access to your OneDrive.", "Downloads everything, then can delete or encrypt it."],
    ["files.readwrite.all", 4, ["files.read", "files.write"], "Read, change and delete every file you can open", "Your OneDrive plus everything shared with you.", "Company-wide data theft or ransomware through one account."],
    ["files.readwrite.appfolder", 0, ["files.app"], "Use its own folder in your OneDrive", "Only a folder created for this app.", ""],
    ["files.read.selected", 1, ["files.app"], "Read only the files you pick", "Files you choose explicitly.", ""],
    ["files.readwrite.selected", 1, ["files.app"], "Use only the files you pick", "Files you choose explicitly.", ""],
    ["sites.read.all", 4, ["files.read"], "Read all SharePoint sites", "Documents and lists in every site you can open.", "Copies the company intranet."],
    ["sites.readwrite.all", 4, ["files.read", "files.write"], "Read and change all SharePoint sites", "Edit documents and lists in every site you can open.", "Company-wide data theft or ransomware."],
    ["sites.manage.all", 4, ["files.read", "files.write"], "Create and manage SharePoint sites", "Create, edit and delete lists and libraries.", "Company-wide data theft or ransomware."],
    ["sites.fullcontrol.all", 4, ["files.read", "files.write", "admin.security"], "Full control of all SharePoint sites", "Including permissions on every site.", "Company-wide data theft and changed sharing permissions."],
    // ── Calendar, contacts, notes, tasks ──────────────────────────────────────
    ["calendars.read", 2, ["calendar.read"], "See your calendar", "Your events, guest lists and meeting links.", "Shows when you are away and who you meet."],
    ["calendars.read.shared", 2, ["calendar.read"], "See calendars shared with you", "Your calendar plus calendars others shared.", ""],
    ["calendars.readbasic", 1, ["calendar.read"], "See when your events are", "Event times and subjects, without attendees or message bodies.", ""],
    ["contacts.read.shared", 2, ["contacts.read"], "See your contacts and shared contacts", "Your contacts plus contact folders others shared.", "A ready-made target list for scams that pretend to be you."],
    ["contacts.readwrite.shared", 3, ["contacts.read", "contacts.write"], "See and change your contacts and shared contacts", "Your contacts plus contact folders others shared.", "A ready-made target list for scams that pretend to be you."],
    ["tasks.read.shared", 1, ["notes.read"], "See your tasks and shared tasks", "Your tasks plus task lists others shared.", ""],
    ["tasks.readwrite.shared", 1, ["notes.read", "notes.write"], "See and change your tasks and shared tasks", "Your tasks plus task lists others shared.", ""],
    ["calendars.readwrite", 3, ["calendar.read", "calendar.write"], "See and change your calendar", "Create, edit and delete events.", "Adds invites with malicious links that look like they come from you."],
    ["calendars.readwrite.shared", 3, ["calendar.read", "calendar.write"], "See and change shared calendars", "Your calendar plus calendars others shared.", ""],
    ["contacts.read", 2, ["contacts.read"], "See your contacts", "Names, emails and phone numbers you saved.", "A ready-made target list for scams that pretend to be you."],
    ["contacts.readwrite", 3, ["contacts.read", "contacts.write"], "See and change your contacts", "Full access to your contacts.", "A ready-made target list for scams that pretend to be you."],
    ["notes.read", 2, ["notes.read"], "Read your OneNote notebooks", "All your notebooks.", "Notes often hold passwords and recovery codes."],
    ["notes.read.all", 3, ["notes.read"], "Read all OneNote notebooks you can open", "Yours and shared notebooks.", "Notes often hold passwords and recovery codes."],
    ["notes.readwrite", 2, ["notes.read", "notes.write"], "Read and change your OneNote notebooks", "All your notebooks.", ""],
    ["notes.readwrite.all", 3, ["notes.read", "notes.write"], "Read and change all OneNote notebooks you can open", "Yours and shared notebooks.", ""],
    ["tasks.read", 1, ["notes.read"], "See your tasks", "Your To Do and Planner tasks.", ""],
    ["tasks.readwrite", 1, ["notes.read", "notes.write"], "See and change your tasks", "Your To Do and Planner tasks.", ""],
    // ── Teams & chat ──────────────────────────────────────────────────────────
    ["chat.read", 3, ["chat.read"], "Read your Teams chats", "Your private and group chat messages.", "Reads private conversations and shared files."],
    ["chat.readwrite", 4, ["chat.read", "chat.send"], "Read and send your Teams chats", "Read and write chat messages as you.", "Messages coworkers as you from inside the company."],
    ["chatmessage.send", 3, ["chat.send"], "Send Teams chat messages as you", "Post messages as you.", "Messages coworkers as you from inside the company."],
    ["channelmessage.read.all", 3, ["chat.read"], "Read all channel messages", "Messages in every team channel you belong to.", ""],
    ["channelmessage.send", 2, ["chat.send"], "Post in channels as you", "Send messages to team channels.", ""],
    ["team.readbasic.all", 1, ["directory.read"], "See the teams you belong to", "Names and descriptions of your teams.", ""],
    ["chat.readbasic", 2, ["directory.read"], "See who you chat with", "Names of your chats and their members, without messages.", "Shows who you talk to."],
    ["chatmember.read", 2, ["directory.read"], "See the members of your chats", "Who is in each of your chats.", "Shows who you talk to."],
    ["channel.readbasic.all", 1, ["directory.read"], "See channel names", "Names and descriptions of channels in your teams.", ""],
    ["onlinemeetings.readwrite", 2, ["calendar.write"], "Create and manage online meetings", "Set up Teams meetings as you.", ""],
    ["onlinemeetings.read", 1, ["calendar.read"], "See your online meetings", "Details of your Teams meetings.", ""],
    // ── Directory & administration ────────────────────────────────────────────
    ["directory.read.all", 3, ["directory.read"], "Read your organisation's directory", "All users, groups, apps and devices.", "A complete map of the organisation for an attacker."],
    ["directory.readwrite.all", 4, ["directory.write"], "Read and change your organisation's directory", "Create and change users, groups and apps.", "Creates hidden accounts and adds itself to privileged groups."],
    ["directory.accessasuser.all", 4, ["directory.write", "admin.security"], "Act as you across the directory", "Everything you can do in the directory, including admin actions if you are an admin.", "If you are an administrator, this is the keys to the organisation."],
    ["group.read.all", 3, ["directory.read", "files.read"], "Read all groups", "Group membership, conversations and files.", ""],
    ["group.readwrite.all", 4, ["directory.write", "files.write"], "Read and change all groups", "Create groups and change members, conversations and files.", "Adds an outsider to internal groups."],
    ["application.readwrite.all", 4, ["admin.security"], "Create and change apps in your organisation", "Register apps and add credentials to existing ones.", "Adds its own secret to a trusted app to keep a permanent back door."],
    ["approleassignment.readwrite.all", 4, ["admin.security"], "Grant permissions to apps", "Assign app roles, including to itself.", "Grants itself any permission it wants."],
    ["rolemanagement.readwrite.directory", 4, ["admin.security"], "Change administrator roles", "Assign and remove admin roles.", "Makes any account a Global Administrator."],
    ["policy.readwrite.conditionalaccess", 4, ["admin.security"], "Change sign-in security policies", "Edit Conditional Access rules.", "Switches off the MFA requirement."],
    ["userauthenticationmethod.readwrite.all", 4, ["admin.security"], "Change users' sign-in methods", "Add or remove MFA methods for any user.", "Registers its own authenticator on someone's account."],
    ["userauthenticationmethod.readwrite", 4, ["admin.security"], "Change your sign-in methods", "Add or remove your own MFA methods.", "Registers the attacker's phone as your second factor."],
    ["device.read.all", 2, ["directory.read"], "See all devices", "Every device registered in your organisation.", ""],
    ["auditlog.read.all", 2, ["directory.read"], "Read audit logs", "Sign-in and activity logs.", ""],
    ["securityevents.read.all", 2, ["directory.read"], "Read security alerts", "Your organisation's security events.", ""],
    // ── Resource-wide "everything that was pre-approved" scopes ───────────────
    [".default", 3, ["unknown"], "Everything this app was pre-configured for", "The request does not list permissions. The app gets whatever its developer configured, which Bouncer cannot see from the link.", "A blank cheque: the real permission list is hidden from this page's address."],
    ["user_impersonation", 4, ["cloud.manage"], "Act as you in Azure", "Manage Azure resources with all of your rights.", "Reads cloud data and starts expensive servers on your bill."]
  ];

  // src/core/scopes.ts
  function index(rows) {
    const m = /* @__PURE__ */ new Map();
    for (const r of rows) m.set(r[0].toLowerCase(), r);
    return m;
  }
  var TABLES = {
    google: index(GOOGLE),
    microsoft: index(MICROSOFT),
    github: index(GITHUB),
    discord: index(DISCORD),
    slack: index(SLACK)
  };
  var MS_RESOURCE = /^(https?:\/\/[^/]+\/|api:\/\/[^/]+\/)/i;
  function normalise(provider, scope) {
    const s = scope.trim();
    if (provider === "google") {
      if (s.toLowerCase().startsWith(GOOGLE_PREFIX)) return s.slice(GOOGLE_PREFIX.length).toLowerCase();
      return s.toLowerCase();
    }
    if (provider === "microsoft") {
      return s.replace(MS_RESOURCE, "").toLowerCase();
    }
    return s.toLowerCase();
  }
  var OIDC = /* @__PURE__ */ new Set(["openid", "profile", "email", "offline_access"]);
  function customApiScope(scope) {
    const s = scope.trim();
    const ownApi = /^api:\/\//i.test(s) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\//i.test(s) || /^https?:\/\//i.test(s) && !/^https?:\/\/[^/]*(microsoft|office|azure|windows|live|outlook|sharepoint|skype|bing|msn|dynamics|powerbi|visualstudio)\b/i.test(s);
    if (!ownApi) return void 0;
    return {
      scope,
      severity: 1,
      caps: ["app.own"],
      title: "Use the app's own service as you",
      detail: "This permission belongs to the app's own backend, not to your Microsoft data. It lets the app's website talk to the app's server in your name.",
      abuse: "",
      known: true
    };
  }
  function lookupScope(provider, scope) {
    const key = normalise(provider, scope);
    if (provider !== "generic") {
      const row = TABLES[provider].get(key);
      if (row) return toInfo(row, scope);
      if (provider === "microsoft" && key.endsWith(".default")) {
        const row2 = TABLES.microsoft.get(".default");
        const info = toInfo(row2, scope);
        if (/management\.(azure|core)/i.test(scope)) {
          return {
            ...info,
            severity: 4,
            caps: ["cloud.manage"],
            title: "Everything you can do in Azure",
            abuse: "Reads cloud data and starts expensive servers on your bill."
          };
        }
        return info;
      }
      if (OIDC.has(key)) return toInfo(TABLES.microsoft.get(key), scope);
      if (provider === "microsoft") {
        const own = customApiScope(scope);
        if (own) return own;
      }
      return unknownScope(scope);
    }
    const oidc = TABLES.microsoft.get(key);
    if (oidc && ["openid", "profile", "email", "offline_access"].includes(key)) return toInfo(oidc, scope);
    return unknownScope(scope);
  }

  // src/core/analyze.ts
  var SEVERITY_POINTS = [0, 3, 10, 22, 38];
  var DECAY = [1, 0.6, 0.4, 0.3, 0.2, 0.15, 0.1];
  var TRUST_WORDS = /\b(security|secure|verification|verify|verified|support|helpdesk|help desk|service desk|admin|administrator|update|upgrade|protection|authenticator|compliance|alert|recovery|billing|it department)\b/i;
  var BRAND_WORDS = {
    google: ["google", "gmail", "g suite", "google workspace"],
    microsoft: ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint", "m365", "azure"],
    github: ["github"],
    discord: ["discord", "nitro"],
    slack: ["slack"],
    generic: []
  };
  var PROVIDER_HOSTS = {
    google: /(^|\.)google\.com$|(^|\.)youtube\.com$/i,
    microsoft: /(^|\.)(microsoft|microsoftonline|live|office|office365|outlook|azure)\.com$/i,
    github: /(^|\.)github\.com$/i,
    discord: /(^|\.)discord(app)?\.com$/i,
    slack: /(^|\.)slack\.com$/i,
    generic: /$^/
  };
  function isLocalHost(h) {
    return h === "localhost" || /^127\./.test(h) || h === "[::1]";
  }
  function nameClaimsOfficial(name, provider) {
    const n = name.toLowerCase().trim();
    for (const brand of BRAND_WORDS[provider]) {
      const idx = n.indexOf(brand);
      if (idx === -1) continue;
      const before = n.slice(0, idx).trimEnd();
      if (/\b(for|to|with|on|in|from|via)$/.test(before)) continue;
      if (idx === 0 || TRUST_WORDS.test(n)) return brand;
    }
    return void 0;
  }
  function grade(score) {
    if (score < 15) return "A";
    if (score < 35) return "B";
    if (score < 55) return "C";
    if (score < 75) return "D";
    return "F";
  }
  var VERDICTS = { A: "allow", B: "allow", C: "caution", D: "danger", F: "block" };
  function sentence(s) {
    return /[.?!]$/.test(s) ? s : s + ".";
  }
  function lowerFirst(s) {
    return s ? s[0].toLowerCase() + s.slice(1) : s;
  }
  function assessScopes(req, category) {
    const userScopes = new Set((req.userScopes ?? []).map((s) => s.toLowerCase()));
    return req.scopes.map((raw) => {
      let info = lookupScope(req.provider, raw);
      if (userScopes.has(raw.toLowerCase()) && info.severity >= 2 && info.severity < 4) {
        info = {
          ...info,
          severity: info.severity + 1,
          title: `${info.title} (as you)`
        };
      }
      if (req.provider === "discord" && raw.toLowerCase() === "bot" && req.botPermissions !== void 0) {
        const perms = DISCORD_PERMISSION_BITS.filter((p) => (req.botPermissions & p.bit) !== 0n);
        if (perms.some((p) => p.critical)) {
          info = {
            ...info,
            severity: 4,
            title: "Add a bot with Administrator power",
            detail: "The bot would get every permission in the server and bypass all channel restrictions.",
            abuse: "An administrator bot can ban every member and delete every channel in seconds."
          };
        } else if (perms.length) {
          info = {
            ...info,
            severity: 3,
            title: "Add a bot with moderation powers",
            detail: `Requested: ${perms.map((p) => p.label.toLowerCase()).join(", ")}.`,
            abuse: "A bot with these permissions can remove members or wipe messages."
          };
        } else {
          info = { ...info, severity: 1, caps: ["community.join"], title: "Add a bot with basic permissions", abuse: "" };
        }
      }
      return { ...info, expectation: scopeExpectation(category, info.caps) };
    });
  }
  function trifecta(caps) {
    const pick = (flag) => [...caps].filter((c) => CAPABILITIES[c][flag]).map((c) => CAPABILITIES[c].label);
    const t = {
      privateData: pick("privateData"),
      untrustedInput: pick("untrustedInput"),
      externalSink: pick("externalSink")
    };
    return {
      ...t,
      complete: t.privateData.length > 0 && t.untrustedInput.length > 0 && t.externalSink.length > 0
    };
  }
  function analyze(input) {
    const req = parseOAuthUrl(input.url);
    if (!req) return null;
    return analyzeRequest(req, input);
  }
  function analyzeRequest(req, input = {}) {
    const appName = input.appName?.trim() || void 0;
    const category = input.category ?? inferCategoryLexical([appName, input.purposeText].filter(Boolean).join(". "));
    const scopes = assessScopes(req, category);
    const caps = new Set(scopes.flatMap((s) => s.caps));
    if (req.offline) caps.add("offline");
    const has = (c) => caps.has(c);
    const maxSeverity = scopes.reduce((m, s) => s.severity > m ? s.severity : m, 0);
    const destination = classifyDestination(req);
    const client = knownClient(req.provider, req.clientId);
    const initiator = input.initiatorHost?.toLowerCase();
    const webInitiated = Boolean(
      initiator && !PROVIDER_HOSTS[req.provider].test(initiator) && !isLocalHost(initiator)
    );
    const isDevice = req.flow === "device";
    const findings = [];
    const add = (f) => findings.push(f);
    const sorted = [...scopes].sort((a, b) => b.severity - a.severity);
    let permissionPoints = 0;
    sorted.forEach((s, i) => {
      permissionPoints += SEVERITY_POINTS[s.severity] * (DECAY[i] ?? 0.1);
    });
    permissionPoints = Math.min(68, permissionPoints);
    const unknown = scopes.filter((s) => !s.known);
    if (unknown.length) {
      add({
        id: "unknown-scopes",
        kind: "permission",
        severity: 2,
        title: `${unknown.length} permission${unknown.length > 1 ? "s" : ""} Bouncer does not recognise`,
        detail: "They are counted as medium risk rather than guessed from their names. Read the provider's own wording for them.",
        points: Math.min(8, unknown.length * 4)
      });
    }
    const blind = !isDevice && req.flow === "authorize" && req.scopes.length === 0;
    if (blind) {
      add({
        id: "no-scopes-visible",
        kind: "permission",
        severity: 2,
        title: "Bouncer could not see which permissions are requested",
        detail: "This address names the app but not what it is asking for. Read the provider's own list on the screen before deciding.",
        points: 36
      });
    }
    const combos = [];
    const combo = (id, severity, points, title, detail) => combos.push({ id, kind: "combo", severity, points, title, detail });
    if (has("mail.read") && has("mail.send")) {
      combo(
        "combo-mail-read-send",
        4,
        12,
        "Can read your mail and reply as you",
        "That is everything needed to reset passwords on your other accounts and to answer people in your name."
      );
    }
    if (has("mail.send") && (has("contacts.read") || has("directory.read"))) {
      combo(
        "combo-worm",
        4,
        10,
        "Can email everyone you know, as you",
        "This exact pairing powered the 2017 \u201CGoogle Docs\u201D worm, which spread to about a million accounts in an hour."
      );
    }
    if (has("mail.settings")) {
      combo(
        "combo-mail-rules",
        4,
        10,
        "Can create hidden mail rules",
        "Forwarding and auto-delete rules are how business-email fraud stays invisible, and they outlive the app."
      );
    }
    if (has("mail.read") && req.offline && !has("mail.send")) {
      combo(
        "combo-mail-offline",
        3,
        8,
        "Can read your inbox silently, long-term",
        "The app keeps reading new mail in the background without you opening it."
      );
    }
    if (has("files.read") && has("files.write")) {
      combo(
        "combo-files-rw",
        3,
        6,
        "Can copy and then destroy your files",
        "Read plus write on everything is what ransomware needs."
      );
    }
    if (has("code.ci") && (has("code.write") || has("code.read"))) {
      combo(
        "combo-supply-chain",
        4,
        12,
        "Can change how your software is built",
        "Build automation runs with your stored secrets. One edited workflow can leak every deploy key."
      );
    }
    if (has("code.admin")) {
      combo(
        "combo-code-admin",
        4,
        8,
        "Can add its own keys or delete repositories",
        "An added SSH key keeps working after the app is removed."
      );
    }
    if (has("admin.security")) {
      combo(
        "combo-admin-security",
        4,
        15,
        "Can change sign-in security itself",
        "Roles, policies or MFA methods: the controls that are supposed to stop an attacker."
      );
    }
    if (has("directory.write")) {
      combo(
        "combo-directory-write",
        4,
        8,
        "Can create or change accounts in your organisation",
        "A new hidden account is the simplest way to stay in."
      );
    }
    if (has("store.publish")) {
      combo(
        "combo-store",
        4,
        12,
        "Can ship software updates to your users",
        "A poisoned update reaches everyone who installed what you publish."
      );
    }
    if (has("cloud.manage")) {
      combo(
        "combo-cloud",
        4,
        8,
        "Can control cloud resources billed to you",
        "Data theft and crypto-mining on your bill are both one API call away."
      );
    }
    combos.sort((a, b) => b.points - a.points);
    let comboPoints = 0;
    for (const c of combos) {
      const room = 30 - comboPoints;
      if (room <= 0) c.points = 0;
      else c.points = Math.min(c.points, room);
      comboPoints += c.points;
      add(c);
    }
    if (req.offline && maxSeverity >= 3) {
      add({
        id: "persistence",
        kind: "permission",
        severity: 3,
        title: "Access survives a password change",
        detail: "The app keeps a long-lived token. Changing your password does not cut it off; only removing the app does.",
        points: 6
      });
    }
    if (isDevice) {
      add({
        id: "device-code",
        kind: "flow",
        severity: input.selfInitiated ? 2 : 4,
        title: input.selfInitiated ? "Device sign-in you say you started" : "A device somewhere is waiting for this code",
        detail: input.selfInitiated ? "Typing the code signs in the device that showed it to you. Check that the app name on the next screen matches what you launched." : "Typing a code here signs in whichever device asked for it. If a person, an email, a chat message or a website gave you the code, that device is theirs, and you are about to hand it your account. Passwords and MFA do not stop this, because you complete them yourself.",
        points: input.selfInitiated ? 20 : 62
      });
      if (webInitiated && !input.selfInitiated) {
        add({
          id: "device-web-lure",
          kind: "flow",
          severity: 4,
          title: `You were sent here from ${initiator}`,
          detail: "Real device sign-ins start on the device itself (a TV, a console, a command-line tool), not from a link on a website.",
          points: 15
        });
      }
    }
    if (req.flow === "admin-consent") {
      add({
        id: "admin-consent",
        kind: "flow",
        severity: 4,
        title: "This grants access for your whole organisation",
        detail: "An administrator approval gives the app these permissions for every user, not only for you. No one else will be asked.",
        points: 30
      });
    }
    if (req.responseType && /\btoken\b/.test(req.responseType) && !isDevice) {
      add({
        id: "implicit-flow",
        kind: "flow",
        severity: 2,
        title: "Uses an outdated, leak-prone sign-in method",
        detail: "The access token is returned in the page address, where browser history and other scripts can see it. Modern apps do not do this.",
        points: 6
      });
    }
    if (!isDevice && !req.hasState && !req.hasPkce && req.provider !== "discord") {
      add({
        id: "no-state",
        kind: "flow",
        severity: 1,
        title: "Missing a standard safety parameter",
        detail: "Well-built apps include a \u201Cstate\u201D value to protect the sign-in. Its absence suggests a hastily made app.",
        points: 3
      });
    }
    if (client?.kind === "first-party-cli" && !isDevice) {
      if (webInitiated) {
        add({
          id: "consentfix",
          kind: "identity",
          severity: 4,
          title: `A website is asking you to sign in to ${client.name}`,
          detail: `${client.name} is a real ${req.providerName} tool that you would normally start yourself on your own computer. ${initiator} started it for you. If the next page shows an error or a \u201Clocalhost\u201D address and you are asked to copy or paste it anywhere, stop: that address contains the key to your account.`,
          points: 42
        });
      } else {
        add({
          id: "first-party-tool",
          kind: "identity",
          severity: 2,
          title: `This is ${client.name}, a real ${req.providerName} tool`,
          detail: "Continue only if you started it yourself a moment ago. Never copy the address of the page that follows to another person or website.",
          points: 12
        });
      }
    }
    if (client?.kind === "abused-tool") {
      add({
        id: "abused-tool",
        kind: "identity",
        severity: 3,
        title: `${client.name} is often connected by attackers`,
        detail: `${client.note} If you did not choose to install it, deny this request.`,
        points: 25
      });
    }
    if (!isDevice) {
      const sensitive = maxSeverity >= 2;
      switch (destination.kind) {
        case "free-hosting":
          add({
            id: "dest-free-hosting",
            kind: "identity",
            severity: sensitive ? 3 : 1,
            title: `Access is delivered to a free page: ${destination.host}`,
            detail: "Anyone can publish a page there in minutes without identifying themselves. Established apps receive access on their own domain.",
            points: sensitive ? 14 : 5
          });
          break;
        case "ip":
          add({
            id: "dest-ip",
            kind: "identity",
            severity: 4,
            title: `Access is delivered to a bare IP address: ${destination.host}`,
            detail: "There is no named website behind this app, so there is no one to hold responsible.",
            points: 20
          });
          break;
        case "insecure":
          add({
            id: "dest-insecure",
            kind: "identity",
            severity: 3,
            title: "Access is delivered over an unencrypted connection",
            detail: "Anyone on the network path could read the token as it is sent.",
            points: 15
          });
          break;
        case "unknown":
          if (maxSeverity >= 3) {
            add({
              id: "dest-unknown",
              kind: "identity",
              severity: 1,
              title: `Bouncer has no record of ${destination.registrable}`,
              detail: "That is not proof of anything, but high-impact permissions deserve a known recipient. A deep check looks up how old this website is.",
              points: 4
            });
          }
          break;
        default:
          break;
      }
      if (destination.host) {
        const use = brandInForeignHost(destination.host);
        if (use?.where === "domain") {
          add({
            id: "dest-lookalike",
            kind: "identity",
            severity: 4,
            title: `The destination imitates \u201C${use.brand}\u201D but is not theirs`,
            detail: `${destination.host} has \u201C${use.brand}\u201D in its registered name, yet it does not belong to that company. Look-alike addresses exist to be mistaken for the real thing.`,
            points: 30
          });
        } else if (use?.where === "tenant") {
          add({
            id: "dest-lookalike-tenant",
            kind: "identity",
            severity: 3,
            title: `A free page that puts \u201C${use.brand}\u201D in its name`,
            detail: `${destination.host} is a free page anyone can create and name. Hobby projects do this, and so does phishing.`,
            points: 15
          });
        } else if (use?.where === "subdomain") {
          add({
            id: "dest-brand-label",
            kind: "identity",
            severity: 1,
            title: `The address starts with \u201C${use.brand}\u201D, but the site is ${destination.registrable}`,
            detail: `Companies often name an integration this way. What matters is whether you trust ${destination.registrable}.`,
            points: 2
          });
        }
        if (/(^|\.)xn--/.test(destination.host)) {
          add({
            id: "dest-punycode",
            kind: "identity",
            severity: 3,
            title: "The destination uses look-alike characters",
            detail: "The address contains characters from another alphabet that can look identical to ordinary letters.",
            points: 15
          });
        }
      }
      const trustedDest = destination.kind === "first-party" || destination.kind === "well-known";
      if (appName && !trustedDest) {
        const brand = nameClaimsOfficial(appName, req.provider);
        if (brand) {
          add({
            id: "name-impersonation",
            kind: "identity",
            severity: 4,
            title: `Calls itself \u201C${appName}\u201D, but it is not from ${req.providerName}`,
            detail: `Anyone can type any name when registering an app. Access would go to ${destination.host ?? "an unknown destination"}, not to ${req.providerName}.`,
            points: 28
          });
        } else if (TRUST_WORDS.test(appName) && maxSeverity >= 2) {
          add({
            id: "name-trust-words",
            kind: "identity",
            severity: 2,
            title: `The name \u201C${appName}\u201D leans on words meant to reassure`,
            detail: "Words like \u201Csecurity\u201D, \u201Cverification\u201D and \u201Csupport\u201D cost nothing to type and are common in consent-phishing apps.",
            points: 8
          });
        }
      }
    }
    if (input.evidence?.domainAgeDays !== void 0 && !isDevice) {
      const d = input.evidence.domainAgeDays;
      if (d < 30) {
        add({
          id: "domain-new",
          kind: "identity",
          severity: 4,
          title: `The destination website is only ${d} day${d === 1 ? "" : "s"} old`,
          detail: "Phishing sites are typically registered days before they are used. Established apps are not.",
          points: 22
        });
      } else if (d < 180) {
        add({
          id: "domain-young",
          kind: "identity",
          severity: 2,
          title: `The destination website is ${Math.round(d / 30)} months old`,
          detail: "Young is not the same as malicious, but it means there is little track record.",
          points: 8
        });
      } else if (d >= 730) {
        add({
          id: "domain-established",
          kind: "trust",
          severity: 0,
          title: `The destination website has existed for ${Math.floor(d / 365)} years`,
          detail: "A long track record does not make an app safe, but throwaway phishing sites do not have one.",
          points: -8
        });
      }
    }
    if (input.evidence?.unverifiedPublisher && !isDevice) {
      add({
        id: "unverified",
        kind: "identity",
        severity: 3,
        title: `${req.providerName} has not verified who made this app`,
        detail: "The provider itself is telling you it could not confirm the developer's identity.",
        points: 10
      });
    }
    const sureOfPurpose = category.method === "embedding" || (category.hits ?? 0) >= 2;
    const mismatched = scopes.filter((s) => sureOfPurpose && s.expectation === "unexpected" && s.severity >= 2).sort((a, b) => b.severity - a.severity);
    let mismatchPoints = 0;
    mismatched.slice(0, 3).forEach((s) => {
      const want = s.severity >= 4 ? 16 : s.severity === 3 ? 10 : 4;
      const points = Math.max(0, Math.min(want, 30 - mismatchPoints));
      mismatchPoints += points;
      add({
        id: `mismatch-${s.scope}`,
        kind: "mismatch",
        severity: s.severity >= 3 ? 3 : 2,
        title: `Why would ${category.label} need to ${lowerFirst(s.title)}?`,
        detail: `Apps of this kind do not normally ask for this. ${s.abuse || s.detail}`,
        points
      });
    });
    if (mismatched.length > 3) {
      add({
        id: "mismatch-more",
        kind: "mismatch",
        severity: 2,
        title: `${mismatched.length - 3} more permission${mismatched.length - 3 > 1 ? "s" : ""} that do not fit its purpose`,
        detail: "The more unrelated permissions an app collects, the less its stated purpose explains the request.",
        points: Math.max(0, Math.min(6, 30 - mismatchPoints))
      });
    }
    const tri = trifecta(caps);
    if (!isDevice && tri.complete) {
      const isAgent = category.id === "ai-assistant";
      add({
        id: "lethal-trifecta",
        kind: "agent",
        severity: isAgent ? 3 : 1,
        title: isAgent ? "One grant gives an AI agent the full \u201Clethal trifecta\u201D" : "This grant combines private data, outside content and a way to send data out",
        detail: isAgent ? `It could ${tri.privateData[0]}, it processes content strangers control (it could ${tri.untrustedInput[0]}), and it could ${tri.externalSink[0]}. Anyone who gets text in front of the agent, for example in an email, can try to steer it, and the agent would act with these permissions.` : `If this app is, or contains, an AI agent, a message from a stranger could instruct it to ${tri.externalSink[0]} using what it can read.`,
        points: isAgent ? 10 : 0
      });
    }
    let score = isDevice ? 0 : permissionPoints;
    for (const f of findings) score += f.points;
    const hardIdentityFlag = findings.some((f) => f.kind === "identity" && f.severity >= 3);
    const trusted = !isDevice && !client && !hardIdentityFlag && (destination.kind === "well-known" || destination.kind === "first-party");
    if (trusted) {
      const before = score;
      score *= 0.6;
      add({
        id: "trusted-destination",
        kind: "trust",
        severity: 0,
        title: `Access goes to ${destination.registrable}, an established service`,
        detail: "The identity provider only delivers access to addresses the app's developer registered, so this is who really receives it.",
        points: Math.round(score - before)
      });
    }
    const ownToolNoLure = client?.kind === "first-party-cli" && !isDevice && !webInitiated && !hardIdentityFlag;
    if (ownToolNoLure) score = Math.min(score * 0.6, 48);
    if (!isDevice && req.flow === "authorize" && maxSeverity <= 1 && !hardIdentityFlag && !client && !blind) {
      score = Math.min(score, 12);
    }
    score = Math.max(0, Math.min(100, Math.round(score)));
    const g = grade(score);
    const verdict = VERDICTS[g];
    findings.sort((a, b) => b.severity - a.severity || b.points - a.points);
    const powers = sorted.filter((s) => s.severity >= 1).slice(0, 3).map((s) => s.title);
    const topPowers = powers.length ? powers : ["Confirm who you are"];
    const top = findings.find((f) => f.kind !== "trust" && f.severity >= 3);
    let headline;
    if (isDevice) {
      headline = input.selfInitiated ? "Looks like a sign-in you started. Check the app name on the next screen." : "Stop. Only enter a code that you created yourself, seconds ago.";
    } else if (verdict === "block") {
      headline = `Don't allow this. ${top ? sentence(top.title) : `It could ${lowerFirst(topPowers[0])}.`}`;
    } else if (verdict === "danger") {
      headline = `High risk. ${top ? sentence(top.title) : `It could ${lowerFirst(topPowers[0])}.`}`;
    } else if (blind && verdict === "caution") {
      headline = "Read the screen carefully. Bouncer could not see the permission list.";
    } else if (verdict === "caution") {
      headline = `Think before allowing. This app could ${lowerFirst(topPowers[0])}.`;
    } else if (g === "A") {
      headline = maxSeverity === 0 ? "Low risk. This only signs you in." : "Low risk. Access is limited.";
    } else {
      headline = "A reasonable request. Know what you are granting.";
    }
    const revokeUrl = REVOKE_URLS[req.provider];
    const advice = [];
    if (isDevice && !input.selfInitiated) {
      advice.push("Do not type the code.");
      advice.push("Contact the sender through a different channel and ask why they need it.");
      advice.push(
        "Already entered it? Sign out of all sessions in your account's security settings and tell your IT team now."
      );
    } else if (isDevice) {
      advice.push("Check that the app and location shown on the next screen match the device in front of you.");
      advice.push("Never enter a code that someone else sent you.");
    } else if (verdict === "block" || verdict === "danger") {
      advice.push("Choose Cancel or Deny. Nothing breaks when you say no.");
      if (mismatched[0]) {
        advice.push(`Ask: why would ${category.label} need to ${lowerFirst(mismatched[0].title)}?`);
      }
      if (findings.some((f) => f.kind === "identity" && f.severity >= 3)) {
        advice.push("If someone sent you this link, check with them through a different channel before doing anything.");
      }
      advice.push(
        `Already allowed it? Remove the app at ${revokeUrl}. Changing your password does not remove its access.`
      );
    } else if (verdict === "caution") {
      advice.push("Allow only if you went looking for this app yourself and trust where the link came from.");
      if (req.provider === "google") {
        advice.push("Google lets you untick individual permissions on the consent screen. Give only what you need.");
      }
      advice.push(`You can remove its access later at ${revokeUrl}.`);
    } else {
      advice.push(`You can remove this app's access at any time at ${revokeUrl}.`);
    }
    return {
      request: req,
      appName,
      category,
      destination,
      scopes,
      findings,
      trifecta: tri,
      blast: blastRadius(caps, req.flow, req.offline, maxSeverity),
      score,
      grade: g,
      verdict,
      headline,
      advice,
      revokeUrl,
      topPowers
    };
  }

  // src/core/demo.ts
  function demoHints(url) {
    try {
      const p = new URL(url).searchParams;
      return {
        appName: p.get("app") ?? void 0,
        purposeText: p.get("purpose") ?? void 0,
        initiatorHost: p.get("from") ?? void 0
      };
    } catch {
      return {};
    }
  }

  // extension/src/styles.ts
  var STYLES = `
:host { all: initial; }
* { box-sizing: border-box; margin: 0; padding: 0; }

.panel, .pill, .gate {
  pointer-events: auto;
  font: 14px/1.5 "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif;
  color: #15140e;
  -webkit-font-smoothing: antialiased;
}
.mono, .bar, .sec-title, .tag, .dest, .kicker { font-family: ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace; }
.disp, .headline, .grade, .stamp, .gate-title, .btn, .pill { font-family: Impact, Haettenschweiler, "Arial Narrow Bold", "Arial Narrow", sans-serif; }

/* \u2500\u2500 Panel \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
.panel {
  position: fixed; top: 14px; right: 14px; width: 388px; max-width: calc(100vw - 28px);
  max-height: calc(100vh - 28px); overflow-y: auto; overscroll-behavior: contain;
  background: #f2eee2;
  box-shadow: 0 0 0 1px rgba(0,0,0,.5), 0 24px 60px -12px rgba(0,0,0,.6);
  border-top: 10px solid #15140e;
  animation: slide .32s cubic-bezier(.2,.8,.2,1) both;
}
.panel[data-verdict="block"], .panel[data-verdict="danger"] {
  border-top: 10px solid transparent;
  border-image: repeating-linear-gradient(-45deg, #b81a0c 0 12px, #15140e 12px 24px) 10;
}
.panel[data-verdict="caution"] { border-top-color: #8f5600; }
.panel[data-verdict="allow"] { border-top-color: #0a6f45; }
@keyframes slide { from { opacity: 0; transform: translateX(24px); } to { opacity: 1; transform: none; } }

.bar {
  display: flex; align-items: center; gap: 10px; padding: 9px 14px;
  font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: #6a6657;
  border-bottom: 1px dashed #cfc8b2;
}
.bar-right { margin-left: auto; }
.x { all: unset; cursor: pointer; width: 22px; height: 22px; display: grid; place-items: center; font: 700 16px/1 ui-monospace, monospace; color: #15140e; border: 1px solid #cfc8b2; }
.x:hover { background: #15140e; color: #f2eee2; }

.sec { padding: 13px 14px 14px; border-bottom: 1px dashed #cfc8b2; }
.sec-title { font-size: 10px; font-weight: 600; letter-spacing: .15em; text-transform: uppercase; color: #6a6657; margin-bottom: 8px; }

.row { display: flex; gap: 12px; align-items: flex-start; }
.grow { flex: 1; min-width: 0; }
.grade { width: 62px; height: 62px; flex: none; display: grid; place-items: center; font-size: 50px; line-height: 1; color: #f2eee2; background: #15140e; }
.panel[data-verdict="allow"] .grade { background: #0a6f45; }
.panel[data-verdict="caution"] .grade { background: #8f5600; }
.panel[data-verdict="danger"] .grade, .panel[data-verdict="block"] .grade { background: #b81a0c; }
.headline { font-size: 21px; font-weight: 400; line-height: 1.04; text-transform: uppercase; letter-spacing: .005em; }
.meter-row { display: flex; align-items: center; gap: 10px; margin-top: 9px; }
.meter { flex: 1; height: 7px; background: #e5dfcd; position: relative; }
.meter i { position: absolute; inset: 0 auto 0 0; background: #15140e; }
.panel[data-verdict="allow"] .meter i { background: #0a6f45; }
.panel[data-verdict="caution"] .meter i { background: #8f5600; }
.panel[data-verdict="danger"] .meter i, .panel[data-verdict="block"] .meter i { background: #b81a0c; }
.small { font-size: 10.5px; font-weight: 600; }
.stamp-row { display: flex; justify-content: flex-end; margin-top: 2px; }
.stamp { font-size: 22px; letter-spacing: .06em; text-transform: uppercase; padding: 3px 10px 2px; border: 3px solid currentColor; border-radius: 5px; transform: rotate(-7deg); opacity: .86; color: #15140e; }
.panel[data-verdict="allow"] .stamp { color: #0a6f45; }
.panel[data-verdict="caution"] .stamp { color: #8f5600; }
.panel[data-verdict="danger"] .stamp, .panel[data-verdict="block"] .stamp { color: #b81a0c; }

.line { font-size: 13.5px; margin-bottom: 4px; }
.note { font-size: 12.5px; color: #6a6657; }
.fog { color: #6a6657; }
.strong { font-size: 13.5px; font-weight: 650; line-height: 1.3; }
.flag { color: #b81a0c; }
.dest { display: inline-block; background: #15140e; color: #f2eee2; font-size: 13px; font-weight: 600; padding: 1px 7px; word-break: break-all; }
.tag { display: inline-block; margin-left: 6px; font-size: 9.5px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; padding: 1px 5px; border: 1px solid #cfc8b2; color: #6a6657; vertical-align: middle; }
.tag.bad { border-color: #b81a0c; color: #b81a0c; }

.list { list-style: none; display: grid; gap: 9px; }
.list li { display: flex; gap: 10px; }
.pips { display: inline-flex; gap: 2px; flex: none; margin-top: 4px; }
.pips i { width: 4px; height: 11px; background: #cfc8b2; }
.pips[data-sev="1"] i:nth-child(-n+1), .pips[data-sev="2"] i:nth-child(-n+2) { background: #15140e; }
.pips[data-sev="3"] i:nth-child(-n+3) { background: #8f5600; }
.pips[data-sev="4"] i { background: #b81a0c; }

.steps { margin: 8px 0 0 12px; padding: 0; list-style: none; counter-reset: s; border-left: 2px solid #15140e; }
.steps li { counter-increment: s; position: relative; padding: 4px 0 4px 20px; font-size: 13px; }
.steps li::before { content: counter(s); position: absolute; left: -10px; top: 5px; width: 18px; height: 18px; display: grid; place-items: center; background: #15140e; color: #f2eee2; font: 600 10px/1 ui-monospace, monospace; }
.steps.light { border-left-color: #e4ff1a; }
.steps.light li { color: #ece8da; font-size: 15px; padding: 6px 0 6px 24px; }
.steps.light li::before { background: #e4ff1a; color: #0c0c0a; }

.advice { list-style: none; display: grid; gap: 5px; }
.advice li { font-size: 13.5px; padding-left: 18px; position: relative; }
.advice li::before { content: "\u2192"; position: absolute; left: 0; font-family: ui-monospace, monospace; font-weight: 700; }

.btn { all: unset; cursor: pointer; display: inline-block; margin-top: 9px; padding: 7px 12px 6px; background: #15140e; color: #f2eee2; font-family: Impact, Haettenschweiler, "Arial Narrow Bold", sans-serif; font-size: 14px; letter-spacing: .06em; text-transform: uppercase; }
.btn:hover { opacity: .86; }
.btn:focus-visible, .x:focus-visible, .pill:focus-visible { outline: 3px solid #e4ff1a; outline-offset: 2px; }

.foot { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px 12px; font-size: 11.5px; }
.foot a { color: #15140e; font-weight: 650; }

/* \u2500\u2500 Minimised pill \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
.pill { all: unset; pointer-events: auto; cursor: pointer; position: fixed; top: 14px; right: 14px; display: flex; align-items: center; gap: 9px; padding: 0 14px 0 0; background: #f2eee2; color: #15140e; font-family: Impact, Haettenschweiler, "Arial Narrow Bold", sans-serif; font-size: 15px; letter-spacing: .05em; text-transform: uppercase; box-shadow: 0 0 0 1px rgba(0,0,0,.5), 0 10px 30px -8px rgba(0,0,0,.6); }
.pill b { width: 36px; height: 36px; display: grid; place-items: center; background: #15140e; color: #f2eee2; font-size: 26px; font-weight: 400; }
.pill[data-verdict="allow"] b { background: #0a6f45; }
.pill[data-verdict="caution"] b { background: #8f5600; }
.pill[data-verdict="danger"] b, .pill[data-verdict="block"] b { background: #b81a0c; }

/* \u2500\u2500 Device-code gate \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500 */
.gate { position: fixed; inset: 0; display: grid; place-items: center; padding: 20px; background: rgba(12,12,10,.93); backdrop-filter: blur(6px); animation: fade .25s ease both; }
@keyframes fade { from { opacity: 0; } to { opacity: 1; } }
.gate-card { width: 100%; max-width: 620px; background: #15150f; border: 1px solid #2c2c22; box-shadow: 0 40px 100px -20px #000; }
.tape { height: 14px; background: repeating-linear-gradient(-45deg, #e4ff1a 0 14px, #0c0c0a 14px 28px); }
.gate-body { padding: 30px 34px 30px; color: #ece8da; }
.kicker { font-size: 11px; letter-spacing: .16em; text-transform: uppercase; color: #a3a091; }
.gate-title { margin-top: 12px; font-size: clamp(38px, 7vw, 62px); line-height: .95; font-weight: 400; text-transform: uppercase; color: #e4ff1a; }
.gate-title.red { color: #ff4130; }
.gate-text { margin-top: 16px; font-size: 16.5px; line-height: 1.5; color: #ece8da; }
.gate-text.flag { color: #ffb21f; font-size: 14.5px; }
.gate-actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 26px; }
.btn.big { margin: 0; padding: 13px 20px 11px; font-size: 19px; background: #e4ff1a; color: #0c0c0a; border: 2px solid #e4ff1a; }
.btn.big.deny { background: #ff4130; border-color: #ff4130; color: #fff; }
.btn.big.ghost { background: transparent; color: #ece8da; border-color: #4a4a3c; }
.btn.big.ghost:hover { border-color: #e4ff1a; color: #e4ff1a; opacity: 1; }
.gate-foot { margin-top: 18px; font-size: 12.5px; color: #a3a091; }

@media (prefers-reduced-motion: reduce) { .panel, .gate { animation: none; } }
`;

  // extension/src/content.ts
  var STAMP = {
    allow: "OK to allow",
    caution: "Think first",
    danger: "High risk",
    block: "Don't allow"
  };
  var state = {
    href: "",
    key: "",
    collapsed: false,
    selfInitiated: false,
    /** The person told us someone else gave them the code. */
    strangerCode: false,
    investigation: null,
    investigating: false,
    investigateError: "",
    initiatorHost: void 0,
    site: "https://bouncer-guard.vercel.app"
  };
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (typeof v === "function") node.addEventListener(k, v);
      else if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const c of children) if (c) node.append(c);
    return node;
  }
  var host = null;
  var root = null;
  function mount() {
    if (root && host?.isConnected) return root;
    host = document.createElement("div");
    host.id = "bouncer-extension-root";
    host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none;";
    root = host.attachShadow({ mode: "closed" });
    root.append(el("style", {}, STYLES));
    document.documentElement.append(host);
    document.documentElement.setAttribute("data-bouncer-active", "1");
    return root;
  }
  function unmount() {
    host?.remove();
    host = null;
    root = null;
    document.documentElement.removeAttribute("data-bouncer-active");
    state.key = "";
  }
  var NAME_PATTERNS = [
    /(?:^|\n)\s*([^\n]{2,80}?) wants (?:additional )?access to your Google Account/i,
    /(?:^|\n)\s*to continue to ([^\n]{2,80})/i,
    /(?:^|\n)\s*([^\n]{2,80}?) by [^\n]{1,80}\s+wants to access your/i,
    /(?:^|\n)\s*Authorize ([^\n]{2,80})/i,
    /(?:^|\n)\s*([^\n]{2,80}?)\s+wants to access your Discord account/i,
    /(?:^|\n)\s*([^\n]{2,80}?) is requesting permission to access/i,
    /Permissions requested\s*\n+\s*([^\n]{2,80})/i
  ];
  function appNameFromPage() {
    const marked = document.querySelector("[data-bouncer-app]")?.textContent?.trim();
    if (marked) return marked.slice(0, 80);
    const text = document.body?.innerText ?? "";
    for (const re of NAME_PATTERNS) {
      const m = re.exec(text);
      const name = m?.[1]?.trim();
      if (name && !/^(an? |the )?(external )?application$/i.test(name)) return name.slice(0, 80);
    }
    return void 0;
  }
  function providerSaysUnverified() {
    const text = document.body?.innerText ?? "";
    return /hasn.t verified this app|this app isn.t verified|\bunverified\b/i.test(text);
  }
  function hostWords(h) {
    if (!h) return "";
    return h.split(".").slice(0, -1).join(" ").replace(/[^a-z]+/gi, " ").replace(/\b(www|app|web|api|auth|login|pages|vercel|netlify|herokuapp|onrender)\b/gi, " ").trim();
  }
  function withinFlow() {
    const p = location.pathname;
    const h = location.hostname;
    if (h === "accounts.google.com") return /^\/(signin\/oauth|o\/oauth2|v3\/signin|AccountChooser|signin\/v2)/.test(p);
    if (h === "github.com") return /^\/login\/(oauth|device)/.test(p) || p === "/login" || p === "/sessions/two-factor";
    if (/discord/.test(h)) return /oauth2|activate|login/.test(p);
    if (/slack\.com$/.test(h)) return /oauth|openid|signin/.test(p);
    return true;
  }
  async function tabContext() {
    try {
      return await chrome.runtime.sendMessage({ type: "context" }) ?? null;
    } catch {
      return null;
    }
  }
  async function run() {
    const here = location.href;
    const hereParsed = parseOAuthUrl(here);
    const ctx = await tabContext();
    const ctxParsed = ctx ? parseOAuthUrl(ctx.url) : null;
    let url = hereParsed ? sanitizeOAuthUrl(here) : null;
    if (ctx && ctxParsed && withinFlow()) {
      const weaker = !hereParsed || hereParsed.provider === ctxParsed.provider && hereParsed.flow !== "device" && hereParsed.scopes.length < ctxParsed.scopes.length;
      if (weaker) url = ctx.url;
    }
    if (!url) {
      unmount();
      return;
    }
    const req = parseOAuthUrl(url);
    const hints = req.demo ? demoHints(here) : {};
    const appName = hints.appName ?? appNameFromPage();
    const initiatorHost = hints.initiatorHost ?? ctx?.initiatorHost;
    const purposeText = hints.purposeText ?? hostWords(initiatorHost);
    state.initiatorHost = initiatorHost;
    const report = analyze({
      url,
      appName,
      purposeText,
      initiatorHost,
      selfInitiated: state.selfInitiated,
      evidence: {
        domainAgeDays: state.investigation?.evidence.domainAgeDays,
        unverifiedPublisher: req.demo ? void 0 : providerSaysUnverified() || void 0
      }
    });
    if (!report) {
      unmount();
      return;
    }
    const key = JSON.stringify([url, appName, state.selfInitiated, state.strangerCode, state.collapsed, state.investigating, state.investigateError, Boolean(state.investigation)]);
    if (key === state.key && host?.isConnected) return;
    state.key = key;
    void chrome.runtime.sendMessage({ type: "verdict", grade: report.grade, verdict: report.verdict, headline: report.headline }).catch(() => {
    });
    render(report, url);
  }
  function rerender() {
    state.key = "";
    void run();
  }
  function pips(sev) {
    return el("span", { class: "pips", "data-sev": String(sev) }, el("i"), el("i"), el("i"), el("i"));
  }
  function section(title, ...children) {
    return el("section", { class: "sec" }, el("h3", { class: "sec-title" }, title), ...children);
  }
  function render(r, url) {
    const shadow = mount();
    shadow.querySelectorAll(".panel, .pill, .gate").forEach((n) => n.remove());
    const isDevice = r.request.flow === "device";
    if (isDevice && !state.selfInitiated) {
      shadow.append(state.strangerCode ? gateStop(r) : gateAsk(r));
      return;
    }
    if (state.collapsed) {
      shadow.append(
        el(
          "button",
          {
            class: "pill",
            "data-verdict": r.verdict,
            click: () => {
              state.collapsed = false;
              rerender();
            }
          },
          el("b", {}, r.grade),
          `Bouncer \xB7 ${STAMP[r.verdict]}`
        )
      );
      return;
    }
    const panel = el("aside", { class: "panel", "data-verdict": r.verdict, role: "complementary", "aria-label": "Bouncer report" });
    panel.append(
      el(
        "header",
        { class: "bar" },
        el("span", {}, "Bouncer \xB7 door slip"),
        el("span", { class: "bar-right" }, `${r.request.providerName}${r.request.demo ? " \xB7 demo" : ""}`),
        el(
          "button",
          {
            class: "x",
            title: "Minimise",
            click: () => {
              state.collapsed = true;
              rerender();
            }
          },
          "\u2013"
        )
      )
    );
    const meter = el("div", { class: "meter" }, el("i", { style: `width:${Math.max(3, r.score)}%` }));
    panel.append(
      el(
        "section",
        { class: "sec verdict" },
        el(
          "div",
          { class: "row" },
          el("div", { class: "grade" }, r.grade),
          el(
            "div",
            { class: "grow" },
            el("h2", { class: "headline" }, r.headline),
            el("div", { class: "meter-row" }, meter, el("span", { class: "mono small" }, `RISK ${r.score}/100`))
          )
        ),
        el("div", { class: "stamp-row" }, el("span", { class: "stamp" }, STAMP[r.verdict]))
      )
    );
    if (!isDevice) {
      panel.append(
        section(
          "Who really gets access",
          r.appName ? el("p", { class: "line" }, "Calls itself ", el("b", {}, `\u201C${r.appName}\u201D`), el("span", { class: "fog" }, " \u2014 a name anyone can type")) : null,
          el(
            "p",
            { class: "line" },
            "Access is delivered to ",
            el("span", { class: "dest" }, r.destination.host ?? "\u2014")
          ),
          el("p", { class: "note" }, r.destination.note),
          r.category.method !== "none" ? el("p", { class: "note" }, `Looks like ${r.category.label}.`) : null
        )
      );
    }
    if (r.scopes.length) {
      const list = el("ul", { class: "list" });
      const sorted = [...r.scopes].sort((a, b) => b.severity - a.severity);
      sorted.slice(0, 5).forEach((s) => {
        list.append(
          el(
            "li",
            {},
            pips(s.severity),
            el(
              "div",
              {},
              el(
                "p",
                { class: "strong" },
                s.title,
                r.category.method !== "none" && s.expectation === "unexpected" && s.severity >= 2 ? el("span", { class: "tag bad" }, "does not fit") : null
              ),
              s.abuse ? el("p", { class: "note" }, s.abuse) : null
            )
          )
        );
      });
      panel.append(
        section(
          `What it could do \xB7 ${r.scopes.length}`,
          list,
          sorted.length > 5 ? el("p", { class: "mono small fog" }, `+ ${sorted.length - 5} more`) : null
        )
      );
    }
    const findings = r.findings.filter((f) => f.points !== 0 || f.kind !== "trust");
    if (findings.length) {
      const list = el("ul", { class: "list" });
      findings.slice(0, 4).forEach((f) => {
        list.append(el("li", {}, pips(f.severity), el("div", {}, el("p", { class: "strong" }, f.title), el("p", { class: "note" }, f.detail))));
      });
      panel.append(section("Why Bouncer says so", list));
    }
    if (r.blast.length && r.verdict !== "allow") {
      const p = r.blast[0];
      const ol = el("ol", { class: "steps" });
      p.steps.forEach((s) => ol.append(el("li", {}, s)));
      panel.append(section("If this goes wrong \xB7 the first hour", el("p", { class: "strong" }, p.title), ol));
    }
    if (!isDevice && r.destination.host && r.destination.kind !== "local" && r.destination.kind !== "ip") {
      const inv = state.investigation;
      const box = section("Deep check \xB7 AI investigator");
      if (inv) {
        const f = inv.facts;
        box.append(
          el(
            "p",
            { class: "line" },
            f.registeredOn ? `Website registered ${f.registeredOn} (${f.domainAgeDays} days ago). ` : "No registration record found. ",
            f.reachable ? f.title ? `It calls itself \u201C${f.title}\u201D.` : "A website answers there." : "No website answers there."
          )
        );
        if (inv.ai) {
          box.append(
            el("p", { class: "strong" }, inv.ai.summary),
            el("p", { class: "note" }, inv.ai.whoIsBehind),
            ...inv.ai.redFlags.slice(0, 3).map((x) => el("p", { class: "note flag" }, `\u25B2 ${x}`))
          );
        } else if (inv.aiNote) {
          box.append(el("p", { class: "note" }, inv.aiNote));
        }
      } else {
        box.append(
          el(
            "p",
            { class: "note" },
            "Looks up the destination website's age and asks an AI model whether the app's purpose justifies these permissions. Sends only the destination address, the app name and the permission list."
          ),
          el(
            "button",
            { class: "btn", click: () => void investigate(r) },
            state.investigating ? "Investigating\u2026" : `Investigate ${r.destination.host}`
          )
        );
        if (state.investigateError) box.append(el("p", { class: "note flag" }, state.investigateError));
      }
      panel.append(box);
    }
    const advice = el("ul", { class: "advice" });
    r.advice.forEach((a) => advice.append(el("li", {}, a)));
    panel.append(section("What to do now", advice));
    panel.append(
      el(
        "footer",
        { class: "foot" },
        el("a", { href: fullReportLink(r, url), target: "_blank", rel: "noopener noreferrer" }, "Full report \u2197"),
        el("span", { class: "fog" }, "Analysed on this device")
      )
    );
    shadow.append(panel);
  }
  function fullReportLink(r, url) {
    const q = new URLSearchParams({ url });
    if (r.appName) q.set("app", r.appName);
    if (state.initiatorHost) q.set("from", state.initiatorHost);
    return `${state.site}/playground?${q.toString()}`;
  }
  function gateAsk(r) {
    const from = r.findings.find((f) => f.id === "device-web-lure");
    return el(
      "div",
      { class: "gate", role: "alertdialog", "aria-label": "Bouncer device code check" },
      el(
        "div",
        { class: "gate-card" },
        el("div", { class: "tape" }),
        el(
          "div",
          { class: "gate-body" },
          el("p", { class: "kicker" }, `Bouncer \xB7 ${r.request.providerName} device sign-in`),
          el("h2", { class: "gate-title" }, "Stop. Whose code is this?"),
          el(
            "p",
            { class: "gate-text" },
            "Typing a code on this page signs in whichever device asked for it. This page is genuine, and that is the trick: if someone else gave you the code, the device is theirs, and your password and MFA will not stop them."
          ),
          from ? el("p", { class: "gate-text flag" }, `${from.title}. ${from.detail}`) : null,
          el(
            "div",
            { class: "gate-actions" },
            el(
              "button",
              {
                class: "btn big deny",
                click: () => {
                  state.strangerCode = true;
                  rerender();
                }
              },
              "Someone gave it to me"
            ),
            el(
              "button",
              {
                class: "btn big ghost",
                click: () => {
                  state.selfInitiated = true;
                  rerender();
                }
              },
              "I created it myself, just now"
            )
          ),
          el("p", { class: "gate-foot" }, "An email, a chat message, a phone call, a website: all of these count as someone else.")
        )
      )
    );
  }
  function gateStop(r) {
    const steps = el("ol", { class: "steps light" });
    (r.blast[0]?.steps ?? []).forEach((s) => steps.append(el("li", {}, s)));
    return el(
      "div",
      { class: "gate", role: "alertdialog" },
      el(
        "div",
        { class: "gate-card" },
        el("div", { class: "tape" }),
        el(
          "div",
          { class: "gate-body" },
          el("p", { class: "kicker" }, "Bouncer"),
          el("h2", { class: "gate-title red" }, "Do not enter it."),
          el("p", { class: "gate-text" }, "This is device-code phishing. Here is what the sender is doing:"),
          steps,
          el(
            "div",
            { class: "gate-actions" },
            el(
              "button",
              {
                class: "btn big",
                click: () => {
                  if (history.length > 1) history.back();
                  else location.href = "about:blank";
                }
              },
              "Leave this page"
            ),
            el(
              "button",
              {
                class: "btn big ghost",
                click: () => {
                  state.strangerCode = false;
                  rerender();
                }
              },
              "Go back"
            )
          ),
          el("p", { class: "gate-foot" }, "Tell the person or team the message claimed to be from, using a channel you already trust.")
        )
      )
    );
  }
  async function investigate(r) {
    if (state.investigating || !r.destination.host) return;
    state.investigating = true;
    state.investigateError = "";
    rerender();
    try {
      const res = await chrome.runtime.sendMessage({
        type: "investigate",
        payload: {
          providerName: r.request.providerName,
          host: r.destination.host,
          appName: r.appName,
          categoryLabel: r.category.method === "none" ? void 0 : r.category.label,
          scopes: r.scopes.map((s) => ({ title: s.title, severity: s.severity }))
        }
      });
      if (res?.ok) state.investigation = res.data;
      else state.investigateError = res?.error ?? "Deep check failed.";
    } catch {
      state.investigateError = "Deep check failed.";
    }
    state.investigating = false;
    rerender();
  }
  async function boot() {
    try {
      const site = await chrome.runtime.sendMessage({ type: "site" });
      if (typeof site === "string" && site) state.site = site;
    } catch {
    }
    state.href = location.href;
    await run();
    setTimeout(() => void run(), 900);
    setTimeout(() => void run(), 2600);
    setInterval(() => {
      if (location.href !== state.href) {
        state.href = location.href;
        state.selfInitiated = false;
        state.strangerCode = false;
        state.investigation = null;
        void run();
      }
    }, 700);
  }
  void boot();
})();
