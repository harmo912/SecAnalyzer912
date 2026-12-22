#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { performScan, type ScanResults } from "./engine.js";
import { htmlReport } from "./report.js";
import { banner } from "./banner.js";
import * as history from "./history.js";

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (n: number) => (s: string) => (tty ? `\x1b[${n}m${s}\x1b[0m` : s);
const red = paint(31), green = paint(32), yellow = paint(33), cyan = paint(36), dim = paint(2), bold = paint(1);

// Le contenu vient du site analysé : on retire les caractères de contrôle
const clean = (s: unknown) => String(s ?? "-").replace(/[\x00-\x1f\x7f-\x9f]/g, " ");

const HELP = `Usage : secanalyzer912 scan <url> [options]
        secanalyzer912 history                liste tes scans
        secanalyzer912 history show <id>      revoit un scan (--json, --html, -o)
        secanalyzer912 history clear          efface ton historique

  --active            envoie des sondes SQLi/XSS (autorisation requise)
  --i-am-authorized   confirme l'autorisation sans question (scripts)
  --no-history        ne pas garder ce scan
  --offline           ne pas interroger la base NVD en direct
  --no-panels         ne cherche pas les panneaux d'administration
  --json              résultat en JSON sur la sortie standard
  --html <fichier>    rapport HTML
  -o, --output <f>    rapport JSON dans un fichier
  -h, --help          cette aide

Variables optionnelles : NVD_API_KEY, VIRUSTOTAL_API_KEY, IPINFO_API_KEY, WHOISXML_API_KEY`;

const section = (t: string) => console.log("\n" + bold(cyan(`▌ ${t}`)));

function show(r: ScanResults) {
  const color = r.score >= 70 ? green : r.score >= 40 ? yellow : red;
  const filled = Math.round(r.score / 5);
  console.log(`\n${bold(clean(r.url))}`);
  console.log(`Score ${color("█".repeat(filled) + "░".repeat(20 - filled))} ${color(bold(`${r.score}/100`))}`);
  r.warnings.forEach((w) => console.log(yellow(`! ${clean(w)}`)));

  section("Cible");
  const o = r.osint;
  console.log(`IP      ${clean(o.ip)}  ${clean(o.country)}  ${clean(o.org)}`);
  console.log(`TLS     ${o.sslValid ? green("valide") : red("absent ou invalide")}  ${o.sslExpiry ? `expire le ${clean(o.sslExpiry)}` : ""}`);
  o.dnsRecords.slice(0, 10).forEach((d) => console.log(dim(`        ${clean(d)}`)));

  section("En-têtes de sécurité");
  r.securityHeaders.forEach((h) => console.log(`${h.present ? green("✔") : red("✘")} ${h.header}`));

  section("Technologies");
  r.technologies.forEach((t) => console.log(`• ${clean(t.name)} ${clean(t.version ?? "")} ${t.cveCount ? yellow(`${t.cveCount} CVE à vérifier`) : ""}`));
  r.technologies.forEach((t) => t.cves.slice(0, 5).forEach((c) =>
    console.log(`   ${c.kev ? red("[EXPLOITÉE]") : dim("[publiée]  ")} ${clean(c.id)} CVSS ${c.cvssScore ?? "?"} ${dim(clean(t.name))}`)));

  section(`Vulnérabilités et indices (${r.vulnerabilities.length})`);
  [...r.vulnerabilities]
    .sort((a, b) => Number(b.confirmed) - Number(a.confirmed))
    .slice(0, 25)
    .forEach((v) => {
      const tag = v.confirmed ? red("[CONFIRMÉ]") : dim("[à vérifier]");
      console.log(`${tag} ${v.type.toUpperCase()} ${v.severity} ${clean(v.parameter ?? "")}\n   ${dim(clean(v.evidence).slice(0, 140))}`);
    });

  if (r.cookies.length) {
    section("Cookies");
    r.cookies.forEach((c) => console.log(`• ${clean(c.name)} : ${c.issues.length ? yellow(`${c.issues.length} problème(s)`) : green("ok")}`));
  }
  if (r.adminPanels.length) {
    section("Panneaux détectés");
    r.adminPanels.forEach((p) => console.log(`• ${p.name} ${dim(clean(p.url))} HTTP ${p.status}`));
  }
  section("Priorités");
  r.recommendations.slice(0, 5).forEach((x, i) => console.log(`${i + 1}. ${clean(x)}`));
}

async function main() {
  const { values: f, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      active: { type: "boolean" },
      "i-am-authorized": { type: "boolean" },
      "no-panels": { type: "boolean" },
      offline: { type: "boolean" },
      "no-history": { type: "boolean" },
      json: { type: "boolean" },
      html: { type: "string" },
      output: { type: "string", short: "o" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [command, target, id] = positionals;
  const output = (r: ScanResults) => {
    if (f.json) console.log(JSON.stringify(r, null, 2));
    else show(r);
    if (f.output) writeFileSync(f.output, JSON.stringify(r, null, 2));
    if (f.html) writeFileSync(f.html, htmlReport(r));
  };

  if (!f.help && command === "history") {
    if (!target) {
      const entries = history.list();
      if (!entries.length) console.log("Aucun scan enregistré.");
      entries.forEach((e) => console.log(`${e.id}  ${e.date.slice(0, 16).replace("T", " ")} UTC  ${String(e.results.score).padStart(3)}/100  ${clean(e.results.url)}`));
    } else if (target === "show" && id) output(history.get(id).results);
    else if (target === "clear") console.log(`${history.clear()} scan(s) effacé(s).`);
    else throw new Error("Commande inconnue. Voir --help.");
    return;
  }

  if (f.help || command !== "scan" || !target) {
    console.log(banner() + HELP);
    process.exitCode = f.help ? 0 : 1;
    return;
  }

  if (f.active && !f["i-am-authorized"]) {
    if (!process.stdin.isTTY) throw new Error("--active exige --i-am-authorized hors terminal interactif.");
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    const answer = await rl.question(`Les sondes actives envoient des payloads à ${clean(target)}.\nAs-tu une autorisation écrite ? Tape "oui" : `);
    rl.close();
    if (answer.trim().toLowerCase() !== "oui") throw new Error("Scan annulé.");
  }

  if (!f.json) console.log(banner());
  const live = process.stderr.isTTY;
  const results = await performScan(target, { active: !!f.active, panels: !f["no-panels"], live: !f.offline }, (p, step) => {
    if (live) process.stderr.write(`\r\x1b[2K${cyan(`[${String(p).padStart(3)}%]`)} ${step}`);
  });
  if (live) process.stderr.write("\r\x1b[2K");

  output(results);
  if (!f["no-history"]) {
    try { history.save(results); }
    catch (e) { console.error(yellow(`Historique non enregistré : ${clean((e as Error).message)}`)); }
  }
}

main().catch((e) => {
  console.error(red(`\nErreur : ${clean(e.message)}`));
  process.exitCode = 1;
});
