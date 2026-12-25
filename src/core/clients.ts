import type { ProviderId } from "./types";

/**
 * Client IDs that matter for phishing.
 *
 * "first-party-cli" entries are genuine Microsoft and GitHub tools. They are
 * dangerous precisely because they are genuine: they are pre-approved in every
 * tenant, show no consent prompt, and can be used by anyone. Device-code
 * phishing and "ConsentFix"-style attacks ask the victim to sign in to one of
 * these real tools so that the attacker's copy of the tool receives the token.
 *
 * "abused-tool" entries are legitimate third-party programs that public threat
 * reports repeatedly find attached to compromised Microsoft 365 accounts.
 */
export interface KnownClient {
  id: string;
  provider: ProviderId;
  name: string;
  kind: "first-party-cli" | "abused-tool";
  note: string;
}

const LIST: KnownClient[] = [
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
  { id: "b15665d9-eda6-4092-8539-0eec376afd59", provider: "microsoft", name: "rclone", kind: "abused-tool", note: "A legitimate sync tool that attackers often use to bulk-download OneDrive and SharePoint files." },
];

const INDEX = new Map(LIST.map((c) => [`${c.provider}:${c.id.toLowerCase()}`, c]));

export function knownClient(provider: ProviderId, clientId: string | undefined): KnownClient | undefined {
  if (!clientId) return undefined;
  return INDEX.get(`${provider}:${clientId.toLowerCase()}`);
}
