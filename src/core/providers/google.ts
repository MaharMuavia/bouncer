import type { Row } from "./shared";

/**
 * Google OAuth scopes. Keys are the scope with the
 * "https://www.googleapis.com/auth/" prefix removed; a few scopes
 * (openid, email, profile, https://mail.google.com/) have no prefix.
 *
 * Row = [scope, severity, capabilities, title, detail, abuse]
 */
export const GOOGLE_PREFIX = "https://www.googleapis.com/auth/";

export const GOOGLE: Row[] = [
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
  ["blogger", 2, ["media.manage"], "Manage your Blogger account", "Posts and comments on your blogs.", ""],
];
