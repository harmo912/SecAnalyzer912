import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lookup } from "../dist/intel.js";

test("veille NVD : failles exploitées en tête, puis cache", async () => {
  let calls = 0;
  const s = http.createServer((_q, res) => {
    calls++;
    res.end(JSON.stringify({ vulnerabilities: [
      { cve: { id: "CVE-A", metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }] } } },
      { cve: { id: "CVE-B", cisaExploitAdd: "2026-01-01" } },
    ] }));
  }).listen(0, "127.0.0.1");
  await new Promise((r) => s.once("listening", r));
  process.env.SECANALYZER912_NVD_URL = `http://127.0.0.1:${s.address().port}`;
  process.env.SECANALYZER912_CACHE = mkdtempSync(join(tmpdir(), "c-"));
  const first = await lookup("PHP", "8.1.2");
  await lookup("PHP", "8.1.2");
  s.close();
  assert.equal(first[0].id, "CVE-B");
  assert.ok(first[0].kev);
  assert.equal(calls, 1);
});
