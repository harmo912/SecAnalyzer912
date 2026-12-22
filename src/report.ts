import type { ScanResults } from "./engine.js";

const esc = (v: unknown) =>
  String(v ?? "-").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const table = (title: string, head: string[], rows: unknown[][]) =>
  `<h2>${title}</h2>` +
  (rows.length
    ? `<div class="w"><table><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr>${rows
        .map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`)
        .join("")}</table></div>`
    : "<p>Rien à signaler.</p>");

export function htmlReport(r: ScanResults): string {
  return `<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecAnalyzer912 : ${esc(r.url)}</title>
<style>body{background:#0b0f14;color:#d7e0ea;font:14px monospace;max-width:960px;margin:auto;padding:24px}
h1,h2{color:#3ddc97}table{border-collapse:collapse;width:100%}td,th{border:1px solid #243040;padding:6px;text-align:left;vertical-align:top;word-break:break-word}.w{overflow-x:auto}</style>
<h1>SecAnalyzer912</h1><p>${esc(r.url)}<br>Score : <b>${r.score}/100</b></p>
${r.warnings.map((w) => `<p>⚠ ${esc(w)}</p>`).join("")}
${table("Vulnérabilités et indices", ["Type", "Gravité", "Confirmé", "Paramètre", "Détail"], r.vulnerabilities.map((v) => [v.type, v.severity, v.confirmed ? "oui" : "non", v.parameter, v.description]))}
${table("En-têtes de sécurité", ["En-tête", "Présent", "Conseil"], r.securityHeaders.map((h) => [h.header, h.present ? "oui" : "non", h.recommendation]))}
${table("Technologies", ["Nom", "Version", "CVE à vérifier"], r.technologies.map((t) => [t.name, t.version, t.cves.map((c) => (c.kev ? `${c.id} (exploitée)` : c.id)).join(", ")]))}
${table("Cookies", ["Nom", "Problèmes"], r.cookies.map((c) => [c.name, c.issues.join(" ; ")]))}
${table("Panneaux détectés", ["Nom", "URL", "HTTP"], r.adminPanels.map((p) => [p.name, p.url, p.status]))}
${table("Recommandations", ["Action"], r.recommendations.map((x) => [x]))}
</html>`;
}
