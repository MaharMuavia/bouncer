import type { Capability, CapabilityId } from "./types";

/**
 * Provider-neutral capability taxonomy. Every scope in the knowledge base maps
 * to one or more of these, which lets the risk engine reason about Google,
 * Microsoft, GitHub, Discord and Slack permissions with one set of rules.
 *
 * The three boolean flags drive the "lethal trifecta" check: a single grant
 * that combines private data, exposure to untrusted content and a way to send
 * data out is dangerous for any app, and especially for an AI agent, because
 * whoever can get text in front of the agent inherits its powers.
 */
export const CAPABILITIES: Record<CapabilityId, Capability> = {
  "identity.basic": { id: "identity.basic", label: "see your name and profile picture" },
  "identity.email": { id: "identity.email", label: "see your email address" },
  "identity.sensitive": {
    id: "identity.sensitive",
    label: "see personal details such as your birthday, phone number or home address",
    privateData: true,
  },
  offline: { id: "offline", label: "keep its access when you are not using it" },
  "mail.read": {
    id: "mail.read",
    label: "read your email",
    privateData: true,
    untrustedInput: true,
  },
  "mail.send": { id: "mail.send", label: "send email as you", externalSink: true },
  "mail.modify": {
    id: "mail.modify",
    label: "delete, move and change your email",
    destructive: true,
  },
  "mail.settings": {
    id: "mail.settings",
    label: "change mail rules, forwarding and auto-replies",
    externalSink: true,
  },
  "files.app": { id: "files.app", label: "use only the files you pick or it creates" },
  "files.read": {
    id: "files.read",
    label: "read all your files",
    privateData: true,
    untrustedInput: true,
  },
  "files.write": {
    id: "files.write",
    label: "change, share and delete your files",
    externalSink: true,
    destructive: true,
  },
  "contacts.read": { id: "contacts.read", label: "see everyone you know", privateData: true },
  "contacts.write": { id: "contacts.write", label: "change your contacts", destructive: true },
  "calendar.read": {
    id: "calendar.read",
    label: "see your calendar",
    privateData: true,
    untrustedInput: true,
  },
  "calendar.write": {
    id: "calendar.write",
    label: "create and change calendar events and invites",
    externalSink: true,
  },
  "chat.read": {
    id: "chat.read",
    label: "read your messages",
    privateData: true,
    untrustedInput: true,
  },
  "chat.send": { id: "chat.send", label: "send messages as you", externalSink: true },
  "notes.read": { id: "notes.read", label: "read your notes and tasks", privateData: true },
  "notes.write": { id: "notes.write", label: "change your notes and tasks", destructive: true },
  "photos.read": { id: "photos.read", label: "see your photos", privateData: true },
  "health.read": {
    id: "health.read",
    label: "see your health, fitness or location history",
    privateData: true,
  },
  "media.manage": {
    id: "media.manage",
    label: "manage your channel, videos and comments",
    externalSink: true,
    destructive: true,
  },
  "ads.manage": {
    id: "ads.manage",
    label: "manage your ad accounts and spending",
    externalSink: true,
  },
  "analytics.read": { id: "analytics.read", label: "read your analytics data", privateData: true },
  "directory.read": {
    id: "directory.read",
    label: "list the people and groups in your organisation",
    privateData: true,
  },
  "directory.write": {
    id: "directory.write",
    label: "change users and groups in your organisation",
    destructive: true,
    externalSink: true,
  },
  "admin.security": {
    id: "admin.security",
    label: "change security settings, roles or sign-in methods",
    destructive: true,
    externalSink: true,
  },
  "code.read": {
    id: "code.read",
    label: "read your private code",
    privateData: true,
    untrustedInput: true,
  },
  "code.write": {
    id: "code.write",
    label: "push changes to your code",
    externalSink: true,
    destructive: true,
  },
  "code.admin": {
    id: "code.admin",
    label: "delete repositories and manage keys, hooks and organisations",
    externalSink: true,
    destructive: true,
  },
  "code.ci": {
    id: "code.ci",
    label: "change the automation that builds and ships your code",
    externalSink: true,
    destructive: true,
  },
  "cloud.manage": {
    id: "cloud.manage",
    label: "control your cloud servers, storage and bills",
    privateData: true,
    externalSink: true,
    destructive: true,
  },
  "store.publish": {
    id: "store.publish",
    label: "publish updates to software other people have installed",
    externalSink: true,
    destructive: true,
  },
  "script.run": {
    id: "script.run",
    label: "run scripts inside your account that can reach the internet",
    externalSink: true,
  },
  "community.join": {
    id: "community.join",
    label: "join servers or groups as you",
    externalSink: true,
  },
  "community.admin": {
    id: "community.admin",
    label: "administer a server: ban members, delete channels, change roles",
    externalSink: true,
    destructive: true,
  },
  "education.read": {
    id: "education.read",
    label: "see classes, rosters and student work",
    privateData: true,
  },
  "app.own": { id: "app.own", label: "use the app's own service as you" },
  unknown: { id: "unknown", label: "use a permission Bouncer does not recognise" },
};

export function cap(id: CapabilityId): Capability {
  return CAPABILITIES[id];
}
