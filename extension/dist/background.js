"use strict";
(() => {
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

  // src/core/destination.ts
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

  // src/core/providers/shared.ts
  var PROVIDER_NAMES = {
    google: "Google",
    microsoft: "Microsoft",
    github: "GitHub",
    discord: "Discord",
    slack: "Slack",
    generic: "this service"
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
    const host = u.hostname.toLowerCase();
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
    if (host === "accounts.google.com") {
      if (/^\/o\/oauth2\/device\/usercode/.test(path)) return { provider: "google", flow: "device" };
      if ((/^\/o\/oauth2\/.*auth/.test(path) || /^\/signin\/oauth/.test(path)) && p.has("client_id")) {
        return { provider: "google", flow: "authorize" };
      }
    }
    if ((host === "www.google.com" || host === "google.com") && /^\/device\/?$/.test(path)) {
      return { provider: "google", flow: "device" };
    }
    if (MS_HOSTS.has(host)) {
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
    if (host === "login.live.com") {
      if (/^\/oauth20_remoteconnect\.srf/.test(path)) return { provider: "microsoft", flow: "device" };
      if (/^\/oauth20_authorize\.srf/.test(path) && p.has("client_id")) {
        return { provider: "microsoft", flow: "authorize", tenant: "consumers" };
      }
    }
    if ((host === "microsoft.com" || host === "www.microsoft.com") && /^\/(devicelogin|link)\/?$/.test(path)) {
      return { provider: "microsoft", flow: "device" };
    }
    if (host === "aka.ms" && /^\/devicelogin\/?$/i.test(path)) return { provider: "microsoft", flow: "device" };
    if (host === "github.com") {
      if (/^\/login\/device(\/|$)/.test(path)) return { provider: "github", flow: "device" };
      if (/^\/login\/oauth\/authorize/.test(path) && p.has("client_id")) {
        return { provider: "github", flow: "authorize" };
      }
    }
    if (DISCORD_HOSTS.has(host)) {
      if (/^\/activate\/?$/.test(path)) return { provider: "discord", flow: "device" };
      if (/^\/(api\/(v\d+\/)?)?oauth2\/authorize/.test(path) && p.has("client_id")) {
        return { provider: "discord", flow: "authorize" };
      }
    }
    if (host === "slack.com" || host.endsWith(".slack.com")) {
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
      for (const key2 of NESTED_KEYS) {
        const inner = p.get(key2);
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
    for (const key2 of NESTED_KEYS) {
      const inner = u.searchParams.get(key2);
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

  // src/core/providers/google.ts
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

  // extension/src/background.ts
  var TTL_MS = 15 * 6e4;
  var key = (tabId) => `tab:${tabId}`;
  function hostOf(origin) {
    if (!origin || origin === "null") return void 0;
    try {
      return new URL(origin).hostname.toLowerCase();
    } catch {
      return void 0;
    }
  }
  var PROVIDER_HOST = /(^|\.)(google\.com|microsoftonline\.com|microsoft\.com|live\.com|windows\.net|github\.com|discord\.com|slack\.com)$|^(localhost|127\.0\.0\.1|bouncer-guard\.vercel\.app)$/;
  var notes = /* @__PURE__ */ new Map();
  function remember(tabId, ctx) {
    notes.set(tabId, ctx);
    void chrome.storage.session.set({ [key(tabId)]: ctx });
  }
  function forget(tabId) {
    notes.delete(tabId);
    void chrome.storage.session.remove(key(tabId));
  }
  async function recall(tabId) {
    const ctx = notes.get(tabId) ?? (await chrome.storage.session.get(key(tabId)))[key(tabId)];
    return ctx && Date.now() - ctx.at < TTL_MS ? ctx : void 0;
  }
  chrome.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (details.tabId < 0 || details.type !== "main_frame") return void 0;
      const tabId = details.tabId;
      const initiatorHost = hostOf(details.initiator);
      const url = parseOAuthUrl(details.url) ? sanitizeOAuthUrl(details.url) : null;
      const prev = notes.get(tabId);
      const fresh = prev && Date.now() - prev.at < TTL_MS ? prev : void 0;
      const sameNavigation = fresh?.requestId === details.requestId;
      const providerStep = Boolean(initiatorHost && PROVIDER_HOST.test(initiatorHost));
      if (!url) {
        if (!sameNavigation && !providerStep) forget(tabId);
        return void 0;
      }
      const parsed = parseOAuthUrl(url);
      const prevParsed = fresh ? parseOAuthUrl(fresh.url) : null;
      const sameFlow = prevParsed !== null && (sameNavigation || providerStep || parsed.scopes.length === 0) && prevParsed.provider === parsed.provider && (parsed.flow === "device" ? prevParsed.flow === "device" : prevParsed.clientId === parsed.clientId);
      remember(
        tabId,
        sameFlow && prevParsed.scopes.length >= parsed.scopes.length ? { ...fresh, requestId: details.requestId, at: Date.now() } : { url, initiatorHost, requestId: details.requestId, at: Date.now() }
      );
      return void 0;
    },
    { urls: ["<all_urls>"], types: ["main_frame"] }
  );
  chrome.tabs.onRemoved.addListener((tabId) => {
    forget(tabId);
    void chrome.storage.session.remove(`verdict:${tabId}`);
  });
  var DEFAULT_API = "https://bouncer-guard.vercel.app";
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    const tabId = sender.tab?.id;
    if (msg?.type === "context" && tabId !== void 0) {
      void recall(tabId).then((ctx) => sendResponse(ctx ? { url: ctx.url, initiatorHost: ctx.initiatorHost } : null));
      return true;
    }
    if (msg?.type === "verdict" && tabId !== void 0) {
      const colors = { allow: "#0a6f45", caution: "#8f5600", danger: "#b81a0c", block: "#b81a0c" };
      void chrome.action.setBadgeText({ tabId, text: String(msg.grade ?? "") });
      void chrome.action.setBadgeBackgroundColor({ tabId, color: colors[msg.verdict] ?? "#15140e" });
      void chrome.storage.session.set({ [`verdict:${tabId}`]: { grade: msg.grade, verdict: msg.verdict, headline: msg.headline } });
      return;
    }
    if (msg?.type === "investigate") {
      void chrome.storage.sync.get({ apiBase: DEFAULT_API }).then(
        ({ apiBase }) => fetch(`${String(apiBase).replace(/\/$/, "")}/api/investigate`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(msg.payload)
        })
      ).then(async (res) => {
        const data = await res.json();
        sendResponse(res.ok ? { ok: true, data } : { ok: false, error: data?.error ?? "Deep check failed." });
      }).catch(() => sendResponse({ ok: false, error: "The deep-check service could not be reached." }));
      return true;
    }
    if (msg?.type === "site") {
      void chrome.storage.sync.get({ apiBase: DEFAULT_API }).then(({ apiBase }) => sendResponse(String(apiBase).replace(/\/$/, "")));
      return true;
    }
  });
})();
