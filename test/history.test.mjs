import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as history from "../dist/history.js";

test("historique : isolé par dossier, consultable et effaçable", () => {
  const a = mkdtempSync(join(tmpdir(), "a-"));
  const b = mkdtempSync(join(tmpdir(), "b-"));
  process.env.SECANALYZER912_HOME = a;
  const id = history.save({ url: "https://example.com", score: 50 });
  assert.equal(history.get(id).results.score, 50);
  assert.throws(() => history.get("../secret"), /invalide/);
  process.env.SECANALYZER912_HOME = b;
  assert.equal(history.list().length, 0);
  process.env.SECANALYZER912_HOME = a;
  assert.equal(history.clear(), 1);
});
