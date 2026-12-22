import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { performScan } from "../dist/engine.js";

const serve = async (handler) => {
  const s = http.createServer(handler).listen(0, "127.0.0.1");
  await new Promise((r) => s.once("listening", r));
  return { url: `http://127.0.0.1:${s.address().port}`, close: () => s.close() };
};
const run = (url, extra = {}) => performScan(url, { active: false, panels: false, ...extra }, () => {});

test("cible injoignable : erreur et aucun score", async () => {
  await assert.rejects(run("http://127.0.0.1:1"), /injoignable/);
});

test("suit les redirections et n'envoie aucun payload par défaut", async () => {
  const seen = [];
  const s = await serve((req, res) => {
    seen.push(req.url);
    if (req.url === "/") return res.writeHead(302, { location: "/home" }).end();
    res.end('<a href="/p?id=1">x</a>');
  });
  const r = await run(s.url);
  s.close();
  assert.ok(r.url.endsWith("/home"));
  assert.ok(seen.every((u) => !u.includes("%27")));
  assert.ok(r.vulnerabilities.filter((v) => v.parameter).every((v) => !v.confirmed && v.severity === "low"));
});

test("mode actif : confirme une erreur SQL", async () => {
  const s = await serve((req, res) =>
    res.end(req.url.includes("%27") ? "You have an error in your SQL syntax" : '<a href="/p?id=1">x</a>')
  );
  const r = await run(s.url, { active: true });
  s.close();
  assert.ok(r.vulnerabilities.some((v) => v.type === "sqli" && v.confirmed));
});

test("un site qui répond 200 partout ne crée pas de faux panneaux", async () => {
  const s = await serve((_req, res) => res.end("ok"));
  const r = await run(s.url, { panels: true });
  s.close();
  assert.ok(r.adminPanels.every((p) => new URL(p.url).port !== new URL(s.url).port));
});
