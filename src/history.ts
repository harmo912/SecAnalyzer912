import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ScanResults } from "./engine.js";

// Stockage local, propre à chaque compte utilisateur. Rien n'est envoyé ailleurs.
const dir = () => process.env.SECANALYZER912_HOME || join(homedir(), ".secanalyzer912", "history");
const ID = /^\d{13}-\d+$/;

export interface Entry { id: string; date: string; results: ScanResults }

export function save(results: ScanResults): string {
  mkdirSync(dir(), { recursive: true, mode: 0o700 });
  chmodSync(dir(), 0o700);
  const id = `${Date.now()}-${process.pid}`;
  const entry: Entry = { id, date: new Date().toISOString(), results };
  writeFileSync(join(dir(), `${id}.json`), JSON.stringify(entry), { mode: 0o600 });
  return id;
}

export function get(id: string): Entry {
  if (!ID.test(id)) throw new Error("Identifiant invalide.");
  try {
    return JSON.parse(readFileSync(join(dir(), `${id}.json`), "utf8"));
  } catch {
    throw new Error("Scan introuvable dans l'historique.");
  }
}

export function list(): Entry[] {
  let files: string[];
  try { files = readdirSync(dir()); } catch { return []; }
  return files
    .filter((f) => f.endsWith(".json") && ID.test(f.slice(0, -5)))
    .sort()
    .reverse()
    .flatMap((f) => { try { return [get(f.slice(0, -5))]; } catch { return []; } });
}

export function clear(): number {
  const entries = list();
  entries.forEach((e) => rmSync(join(dir(), `${e.id}.json`)));
  return entries.length;
}
