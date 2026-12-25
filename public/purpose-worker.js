/*
 * Bouncer purpose model — runs entirely in this browser tab.
 *
 * A small sentence-embedding model (all-MiniLM-L6-v2, 8-bit quantised, about
 * 23 MB, cached by the browser after the first load) turns "what the app says
 * it does" into a vector and compares it with one prototype vector per app
 * category. The text never leaves the device.
 *
 * This is a plain module worker that loads Transformers.js from a CDN, so it
 * needs no bundler configuration.
 */
import { pipeline } from "https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2";

const MODEL = "Xenova/all-MiniLM-L6-v2";
/** Below this cosine similarity the model says "I don't know" rather than guess. */
const MIN_SIMILARITY = 0.24;
const TEMPERATURE = 0.06;
/** When the best category barely beats the others, that is a guess. Say "unknown". */
const MIN_CONFIDENCE = 0.35;

let extractor = null;
let categories = [];
let prototypes = [];

async function embed(texts) {
  const out = await extractor(texts, { pooling: "mean", normalize: true });
  return out.tolist();
}

function dot(a, b) {
  let s = 0;
  for (let i = 0; i < a.length; i++) s += a[i] * b[i];
  return s;
}

function normalise(v) {
  const n = Math.sqrt(dot(v, v)) || 1;
  return v.map((x) => x / n);
}

async function init(cats) {
  categories = cats;
  const files = new Map();
  extractor = await pipeline("feature-extraction", MODEL, {
    dtype: "q8",
    progress_callback: (p) => {
      if (p.status !== "progress" || !p.total) return;
      files.set(p.file, [p.loaded, p.total]);
      let loaded = 0;
      let total = 0;
      for (const [l, t] of files.values()) {
        loaded += l;
        total += t;
      }
      self.postMessage({ type: "progress", progress: Math.round((loaded / total) * 100) });
    },
  });

  // Each category prototype is the mean of its description and a keyword sentence.
  const texts = cats.flatMap((c) => [c.description, `An app for ${c.keywords.slice(0, 8).join(", ")}.`]);
  const vectors = await embed(texts);
  prototypes = cats.map((_, i) => {
    const a = vectors[i * 2];
    const b = vectors[i * 2 + 1];
    return normalise(a.map((x, j) => (x + b[j]) / 2));
  });
  self.postMessage({ type: "ready" });
}

async function classify(id, text) {
  const [v] = await embed([text.slice(0, 600)]);
  const sims = prototypes.map((p) => dot(v, p));
  let best = 0;
  for (let i = 1; i < sims.length; i++) if (sims[i] > sims[best]) best = i;

  if (sims[best] < MIN_SIMILARITY) {
    self.postMessage({ type: "result", id, category: null, similarity: sims[best] });
    return;
  }
  // Softmax over similarities gives a confidence that reflects the margin to the runner-up.
  const exps = sims.map((s) => Math.exp((s - sims[best]) / TEMPERATURE));
  const confidence = 1 / exps.reduce((a, b) => a + b, 0);
  if (confidence < MIN_CONFIDENCE) {
    self.postMessage({ type: "result", id, category: null, similarity: sims[best] });
    return;
  }
  const c = categories[best];
  self.postMessage({
    type: "result",
    id,
    similarity: sims[best],
    category: { id: c.id, label: c.label, confidence, method: "embedding" },
  });
}

self.onmessage = async (e) => {
  const m = e.data;
  try {
    if (m.type === "init") await init(m.categories);
    else if (m.type === "classify") await classify(m.id, m.text);
  } catch (err) {
    self.postMessage({ type: "error", id: m.id, message: String(err && err.message ? err.message : err) });
  }
};
