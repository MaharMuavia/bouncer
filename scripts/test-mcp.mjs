// Smoke test for the agent tool: starts the MCP server over stdio, lists its
// tools and calls check_consent_request on an attack and on a safe request.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const transport = new StdioClientTransport({ command: "npx", args: ["tsx", "mcp/server.ts"] });
const client = new Client({ name: "bouncer-smoke-test", version: "0.0.0" });
await client.connect(transport);

const { tools } = await client.listTools();
console.log("tools:", tools.map((t) => t.name).join(", "));

const cases = [
  {
    label: "device code from a website",
    args: { url: "https://www.microsoft.com/devicelogin", sent_from: "teams-meeting-join.example" },
    expectStop: true,
  },
  {
    label: "PDF converter asking for Gmail",
    args: {
      url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=x.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fquickpdf-tools.web.app%2Fcb&response_type=code&state=s&access_type=offline&scope=openid%20email%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly",
      app_name: "QuickPDF Converter",
      purpose: "Convert PDF to Word free",
      sent_from: "quickpdf-tools.web.app",
    },
    expectStop: true,
  },
  {
    label: "plain sign-in",
    args: {
      url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=x.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fwww.duolingo.com%2Fcb&response_type=code&state=s&scope=openid%20email%20profile",
      app_name: "Duolingo",
    },
    expectStop: false,
  },
  { label: "not an OAuth page", args: { url: "https://example.com/" }, expectRecognised: false },
];

let failed = 0;
for (const c of cases) {
  const res = await client.callTool({ name: "check_consent_request", arguments: c.args });
  const s = res.structuredContent;
  const ok =
    c.expectRecognised === false ? s.recognised === false : s.recognised === true && s.must_not_approve === c.expectStop;
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${c.label}  →  ${s.recognised ? `${s.verdict} (${s.grade}, ${s.risk_score}) must_not_approve=${s.must_not_approve}` : "not recognised"}`);
}
console.log("\n--- text an agent sees for the first case ---");
const first = await client.callTool({ name: "check_consent_request", arguments: cases[0].args });
console.log(first.content[0].text);

await client.close();
process.exit(failed ? 1 : 0);
