import type { Row } from "./shared";

/**
 * Microsoft identity platform / Microsoft Graph delegated permissions.
 * Keys are lower-cased and have any resource prefix
 * (https://graph.microsoft.com/, https://outlook.office.com/ …) removed.
 *
 * Row = [scope, severity, capabilities, title, detail, abuse]
 */
export const MICROSOFT: Row[] = [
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
  ["user_impersonation", 4, ["cloud.manage"], "Act as you in Azure", "Manage Azure resources with all of your rights.", "Reads cloud data and starts expensive servers on your bill."],
];
