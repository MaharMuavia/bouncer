import { investigate, InvestigateInput } from "@/ai/investigate";

/**
 * POST /api/investigate — the "Deep check".
 * Body: destination host, claimed app name and permission titles. Nothing that
 * identifies the person asking. Used by the playground, the browser extension
 * (opt-in) and the agent tool.
 */
export const maxDuration = 40;

// Best-effort per-instance limiter: 12 investigations per address per 5 minutes.
const WINDOW_MS = 5 * 60_000;
const LIMIT = 12;
const hits = new Map<string, number[]>();

function limited(key: string): boolean {
  const now = Date.now();
  const recent = (hits.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
  recent.push(now);
  hits.set(key, recent);
  if (hits.size > 5000) hits.clear();
  return recent.length > LIMIT;
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type",
};

export function OPTIONS() {
  return new Response(null, { status: 204, headers: CORS });
}

export async function POST(req: Request) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  if (limited(ip)) {
    return Response.json({ error: "Too many deep checks. Try again in a few minutes." }, { status: 429, headers: CORS });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return Response.json({ error: "Expected JSON." }, { status: 400, headers: CORS });
  }
  const parsed = InvestigateInput.safeParse(body);
  if (!parsed.success) {
    return Response.json({ error: "Invalid request." }, { status: 400, headers: CORS });
  }

  const result = await investigate(parsed.data);
  return Response.json(result, { headers: { ...CORS, "cache-control": "no-store" } });
}
