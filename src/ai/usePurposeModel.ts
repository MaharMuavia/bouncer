"use client";

import { useEffect, useSyncExternalStore } from "react";
import { CATEGORIES, type AppCategory } from "@/core";

/**
 * React binding for the on-device purpose model (see public/purpose-worker.js).
 * One worker is shared by the whole app. If the model cannot load (offline,
 * blocked CDN, very old browser) the status becomes "error" and the engine
 * silently keeps using its keyword matcher.
 */
type Status = "idle" | "loading" | "ready" | "error";

interface State {
  status: Status;
  progress: number;
}

let state: State = { status: "idle", progress: 0 };
const listeners = new Set<() => void>();
let worker: Worker | null = null;
let nextId = 1;
const pending = new Map<number, (c: AppCategory | null) => void>();
const cache = new Map<string, AppCategory | null>();

function set(next: Partial<State>) {
  state = { ...state, ...next };
  listeners.forEach((l) => l());
}

function start() {
  if (worker || typeof window === "undefined") return;
  try {
    worker = new Worker("/purpose-worker.js", { type: "module" });
  } catch {
    set({ status: "error" });
    return;
  }
  set({ status: "loading", progress: 0 });
  worker.onmessage = (e: MessageEvent) => {
    const m = e.data;
    if (m.type === "progress") set({ progress: m.progress });
    else if (m.type === "ready") set({ status: "ready", progress: 100 });
    else if (m.type === "result") {
      pending.get(m.id)?.(m.category);
      pending.delete(m.id);
    } else if (m.type === "error") {
      if (m.id && pending.has(m.id)) {
        pending.get(m.id)?.(null);
        pending.delete(m.id);
      } else {
        set({ status: "error" });
      }
    }
  };
  worker.onerror = () => set({ status: "error" });
  worker.postMessage({
    type: "init",
    categories: CATEGORIES.map(({ id, label, description, keywords }) => ({ id, label, description, keywords })),
  });
}

function classify(text: string): Promise<AppCategory | null> {
  const key = text.trim().toLowerCase();
  if (cache.has(key)) return Promise.resolve(cache.get(key)!);
  if (!worker || state.status !== "ready") return Promise.resolve(null);
  return new Promise((resolve) => {
    const id = nextId++;
    pending.set(id, (c) => {
      cache.set(key, c);
      resolve(c);
    });
    worker!.postMessage({ type: "classify", id, text });
  });
}

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};
const SERVER_STATE: State = { status: "idle", progress: 0 };

export function usePurposeModel() {
  const s = useSyncExternalStore(subscribe, () => state, () => SERVER_STATE);
  useEffect(() => {
    start();
  }, []);
  return { ...s, classify };
}
