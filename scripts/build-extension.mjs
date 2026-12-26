// Builds the browser extension into extension/dist (load that folder as "unpacked").
//
//   pnpm build:ext                                      uses the hosted site
//   BOUNCER_SITE=http://localhost:3000 pnpm build:ext   uses your local dev server
//
// BOUNCER_SITE is where "Full report" links and the optional Deep check point.
import { build } from "esbuild";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { deflateRawSync, deflateSync } from "node:zlib";

const site = (process.env.BOUNCER_SITE || "https://bouncer-guard.vercel.app").replace(/\/$/, "");
const out = "extension/dist";

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

await build({
  entryPoints: {
    background: "extension/src/background.ts",
    content: "extension/src/content.ts",
    popup: "extension/src/popup.ts",
  },
  bundle: true,
  format: "iife",
  target: "chrome110",
  outdir: out,
  define: {
    __BOUNCER_SITE__: JSON.stringify(site),
    __BOUNCER_SHADOW__: JSON.stringify(process.env.BOUNCER_SHADOW === "open" ? "open" : "closed"),
  },
  legalComments: "none",
  logLevel: "info",
});

for (const f of ["manifest.json", "popup.html"]) copyFileSync(`extension/static/${f}`, `${out}/${f}`);

// ── Icons: a high-visibility square with a black "B", drawn here so the repo
//    carries no binary assets. ──────────────────────────────────────────────
const GLYPH = ["11110", "10001", "10001", "11110", "10001", "10001", "11110"];
const CRC = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
function icon(size) {
  const px = Buffer.alloc(size * size * 4);
  const cell = Math.floor((size * 0.62) / 7);
  const gw = cell * 5;
  const gh = cell * 7;
  const ox = Math.floor((size - gw) / 2);
  const oy = Math.floor((size - gh) / 2);
  const radius = size * 0.18;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const i = (y * size + x) * 4;
      // Rounded corners.
      const cx = Math.min(x, size - 1 - x);
      const cy = Math.min(y, size - 1 - y);
      const inCorner = cx < radius && cy < radius && Math.hypot(radius - cx, radius - cy) > radius;
      const gx = Math.floor((x - ox) / cell);
      const gy = Math.floor((y - oy) / cell);
      const ink = x >= ox && y >= oy && gx < 5 && gy < 7 && GLYPH[gy][gx] === "1";
      const [r, g, b] = ink ? [12, 12, 10] : [228, 255, 26];
      px[i] = r;
      px[i + 1] = g;
      px[i + 2] = b;
      px[i + 3] = inCorner ? 0 : 255;
    }
  }
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    px.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
for (const s of [16, 48, 128]) writeFileSync(`${out}/icon-${s}.png`, icon(s));

// ── Download: the shipping build as one zip, served by the website, so trying the
//    extension does not require cloning the repository. Test builds are never zipped.
const shipping = process.env.BOUNCER_SHADOW !== "open" && !process.env.BOUNCER_SITE;
if (shipping) {
  const folder = "bouncer-extension";
  const local = [];
  const central = [];
  let offset = 0;
  const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
  for (const file of readdirSync(out).sort()) {
    const data = readFileSync(`${out}/${file}`);
    const name = Buffer.from(`${folder}/${file}`);
    const packed = deflateRawSync(data, { level: 9 });
    // Fixed timestamp (1 Jan 2026) so the same source always gives the same zip.
    const meta = Buffer.concat([u16(20), u16(0), u16(8), u16(0), u16(((2026 - 1980) << 9) | (1 << 5) | 1), u32(crc32(data)), u32(packed.length), u32(data.length), u16(name.length), u16(0)]);
    local.push(u32(0x04034b50), meta, name, packed);
    central.push(Buffer.concat([u32(0x02014b50), u16(20), meta, u16(0), u16(0), u16(0), u32(0), u32(offset), name]));
    offset += 4 + meta.length + name.length + packed.length;
  }
  const dir = Buffer.concat(central);
  const end = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(central.length), u16(central.length), u32(dir.length), u32(offset), u16(0)]);
  writeFileSync("public/bouncer-extension.zip", Buffer.concat([...local, dir, end]));
  console.log(`Download built  → public/bouncer-extension.zip (${central.length} files)`);
}

console.log(`\nExtension built → ${out}  (site: ${site})`);
